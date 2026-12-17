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
 * UrdOS: EAP-AKA (IETF RFC 4187) and EAP-AKA' (RFC 9048) on the card's side, with the part of RFC
 * 3748 the card's side of the conversation needs, for the DF EAP of TS 102 310 v9.1
 * (core/src/eap.c) and the SSIM (core/src/ssim.c). What it is given and what it gives: urdos/eap.h.
 */
#include <string.h>

#include "internal.h"
#include "urdos/aka.h"
#include "urdos/crypto.h"
#include "urdos/crypto_sha1.h"
#include "urdos/eap.h"
#include "urdos/sqn.h"
#include "urdos/wipe.h"

/* RFC 3748 clause 4: the Codes; clause 5: the Types the EAP layer answers itself. */
#define EAP_REQUEST 1u
#define EAP_RESPONSE 2u
#define EAP_SUCCESS 3u
#define EAP_FAILURE 4u
#define EAP_HEADER 4u
#define EAP_TYPE_IDENTITY 1u
#define EAP_TYPE_NOTIFICATION 2u
#define EAP_TYPE_NAK 3u
/* RFC 4187 clause 11: the Subtypes. */
#define SUB_CHALLENGE 1u
#define SUB_REJECT 2u
#define SUB_SYNC_FAILURE 4u
#define SUB_IDENTITY 5u
#define SUB_NOTIFICATION 12u
#define SUB_REAUTHENTICATION 13u
#define SUB_CLIENT_ERROR 14u
/* The attribute types (clause 11; RFC 9048 clauses 3.1, 3.2 and 4). */
enum {
    AT_RAND = 1,
    AT_AUTN = 2,
    AT_RES = 3,
    AT_AUTS = 4,
    AT_PADDING = 6,
    AT_PERMANENT_ID_REQ = 10,
    AT_MAC = 11,
    AT_NOTIFICATION = 12,
    AT_ANY_ID_REQ = 13,
    AT_IDENTITY = 14,
    AT_FULLAUTH_ID_REQ = 17,
    AT_COUNTER = 19,
    AT_COUNTER_TOO_SMALL = 20,
    AT_NONCE_S = 21,
    AT_CLIENT_ERROR_CODE = 22,
    AT_KDF_INPUT = 23,
    AT_KDF = 24,
    AT_IV = 129,
    AT_ENCR_DATA = 130,
    AT_NEXT_PSEUDONYM = 132,
    AT_NEXT_REAUTH_ID = 133,
    AT_CHECKCODE = 134,
    AT_RESULT_IND = 135,
    AT_BIDDING = 136
};
/* "Attributes numbered within the range 0 through 127 are called non-skippable attributes" (clause 8.1). */
#define AT_SKIPPABLE 128u
/* The EAP-AKA header: Code, Identifier, Length, Type, Subtype, two reserved octets (clause 8.1). */
#define AKA_HEADER 8u
#define MAC_LEN 16u
#define RAND_AT 4u /* AT_RAND's, AT_AUTN's, AT_MAC's, AT_IV's, AT_NONCE_S's value after two reserved octets */
/* Clause 10.19: the S and P bits of a notification code, and "Success" (32768). */
#define NOTIFY_S 0x8000u
#define NOTIFY_P 0x4000u
#define NOTIFY_SUCCESS 0x8000u
/* RFC 9048 clause 4: AT_BIDDING's D bit, the first of its value. */
#define BIDDING_D 0x80u
/* RFC 9048 clause 3.2: the one KDF the RFC defines. */
#define KDF_DEFAULT 1u
#define KDFS_OFFERED_MAX 8u
/* TS 33.402 v19 Annex A.2 (page 65): "FC = 0x20". TS 33.102 v19.1 Annex F (page 74): the AMF separation bit, the first of the AMF. */
#define FC_CK_IK_PRIME 0x20u
#define AMF_SEPARATION 0x80u
#define AUTN_AMF_AT 6u
/* What AT_ENCR_DATA's plaintext this card reads (a pseudonym and a fast re-authentication identity of its own maximum). */
#define PLAINTEXT_MAX 320u
/* At most three EAP/AKA-Identity rounds (clause 4.1.5). */
#define ROUNDS_MAX 3u

enum {
    STATE_START = 0,
    STATE_IDENTITY,      /* EAP/AKA-Identity rounds */
    STATE_AUTHENTICATED, /* a challenge or a fast re-authentication answered: the peer has authenticated the server */
    STATE_SUCCESS_NOTED, /* the protected success indication answered (clause 6.2) */
    STATE_FAILING        /* a Client-Error or Authentication-Reject sent, or a failure notification answered */
};
#define FLAG_METHOD_ANSWERED 0x0001u /* a Response of the method was sent: no Nak after it (RFC 3748 clause 4.1) */
#define FLAG_RESULT_IND 0x0002u      /* both sides gave AT_RESULT_IND */
#define FLAG_NOTIFIED 0x0004u        /* the one EAP-AKA notification round of the exchange */
#define FLAG_REAUTH 0x0008u          /* the fast re-authentication identity was sent; `keys` are its state */
#define FLAG_REAUTHED 0x0010u        /* the fast re-authentication round succeeded: MSK and EMSK from `session` */
#define FLAG_CHECKCODE 0x0020u       /* AKA-Identity rounds are in `checkcode` */
#define FLAG_IDENTITY 0x0040u        /* `identity` is known */
#define FLAG_STARTED 0x0080u         /* URDOS_EAP_STARTED was said */

/* ---- the tables (urdos/eap.h) ---- */

#define Z URDOS_EAP_Z
#define O URDOS_EAP_O
#define Q URDOS_EAP_Q
#define F URDOS_EAP_F
#define P URDOS_EAP_P
#define M URDOS_EAP_M
#define ROW(NAME, TYPE, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, E) { TYPE, { c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11 }, E },
static const urdos_eap_attribute_row AKA_ROWS[] = { URDOS_EAP_AKA_ATTRIBUTES(ROW) };
static const urdos_eap_attribute_row PRIME_ROWS[] = { URDOS_EAP_AKA_PRIME_ATTRIBUTES(ROW) };
#undef ROW
#undef Z
#undef O
#undef Q
#undef F
#undef P
#undef M
#define ROWS_MAX (sizeof(PRIME_ROWS) / sizeof(PRIME_ROWS[0]))
_Static_assert(sizeof(AKA_ROWS) <= sizeof(PRIME_ROWS), "ROWS_MAX holds either table");

const urdos_eap_attribute_row *urdos_eap_attributes(uint8_t method, size_t *count)
{
    if (method == URDOS_EAP_TYPE_AKA) {
        *count = sizeof(AKA_ROWS) / sizeof(AKA_ROWS[0]);
        return AKA_ROWS;
    }
    if (method == URDOS_EAP_TYPE_AKA_PRIME) {
        *count = sizeof(PRIME_ROWS) / sizeof(PRIME_ROWS[0]);
        return PRIME_ROWS;
    }
    *count = 0;
    return NULL;
}

/* The messages of the table by number (1 to 11). */
enum { MSG_IDENTITY_REQ = 1, MSG_CHALLENGE_REQ = 3, MSG_NOTIFICATION_REQ = 5, MSG_REAUTH_REQ = 8 };

/* ---- attributes ---- */

typedef struct {
    const urdos_eap_attribute_row *rows;
    size_t row_count;
    uint8_t count[ROWS_MAX];
    uint16_t at[ROWS_MAX];   /* the first one's offset in the packet (its type octet) */
    uint16_t size[ROWS_MAX]; /* its octets */
    uint16_t kdfs[KDFS_OFFERED_MAX];
    uint8_t kdf_count;
    bool bad;
} attributes;

static int row_of(const attributes *a, uint8_t type)
{
    for (size_t i = 0; i < a->row_count; i++) {
        if (a->rows[i].type == type) {
            return (int)i;
        }
    }
    return -1;
}

/* The value's shape of a known attribute (RFC 4187 clauses 10.2 to 10.20, RFC 9048 3.1, 3.2, 3.4.3 and 4). */
static bool shape_holds(uint8_t method, uint8_t type, const uint8_t *v, size_t size)
{
    size_t actual;

    switch (type) {
    case AT_PERMANENT_ID_REQ:
    case AT_ANY_ID_REQ:
    case AT_FULLAUTH_ID_REQ:
    case AT_RESULT_IND:
    case AT_COUNTER:
    case AT_COUNTER_TOO_SMALL:
    case AT_NOTIFICATION:
    case AT_CLIENT_ERROR_CODE:
    case AT_KDF:
    case AT_BIDDING:
        return size == 4u;
    case AT_RAND:
    case AT_AUTN:
    case AT_MAC:
    case AT_IV:
    case AT_NONCE_S:
        return size == 20u;
    case AT_AUTS:
        return size == 16u;
    case AT_RES:
        /* "the length of the AKA RES can vary between 32 and 128 bits", in bits, padded to four octets. */
        actual = ((size_t)v[2] << 8) | v[3];
        return actual >= 32u && actual <= 128u && actual % 8u == 0u && size == 4u + ((actual / 8u + 3u) & ~(size_t)3u);
    case AT_IDENTITY:
    case AT_NEXT_PSEUDONYM:
    case AT_NEXT_REAUTH_ID:
    case AT_KDF_INPUT:
        /* An actual length, then the value padded with zeros to four octets. */
        actual = ((size_t)v[2] << 8) | v[3];
        return actual <= size - 4u && size - 4u - actual < 4u;
    case AT_ENCR_DATA:
        return size >= 4u + URDOS_AES_BLOCK && (size - 4u) % URDOS_AES_BLOCK == 0u;
    case AT_PADDING:
        /* "The length of the Padding attribute is 4, 8, or 12 bytes"; "The recipient of the message MUST verify that the pad bytes are set to zero". */
        if (size > 12u) {
            return false;
        }
        for (size_t i = 2u; i < size; i++) {
            if (v[i] != 0u) {
                return false;
            }
        }
        return true;
    case AT_CHECKCODE:
        return size == 4u || size == 4u + urdos_hash_len(method == URDOS_EAP_TYPE_AKA ? URDOS_HASH_SHA1 : URDOS_HASH_SHA256);
    default:
        return false;
    }
}

/*
 * The attributes of `region` (`base` its place in the packet): clause 8.1's Type and Length (in multiples of four, none
 * 0), each known one's shape, the count of each; a non-skippable type the method's table does not have is bad (clause
 * 8.1: the peer "MUST send the EAP-Response/AKA-Client-Error"), a skippable one ignored. AT_BIDDING is known to EAP-AKA
 * only where the application offers EAP-AKA' ("A peer not supporting EAP-AKA' will simply ignore this attribute").
 */
static void parse(const urdos_eap_peer *peer, const uint8_t *region, size_t len, size_t base, attributes *a)
{
    size_t at = 0;
    size_t rows;

    memset(a, 0, sizeof(*a));
    a->rows = urdos_eap_attributes(peer->method, &rows);
    a->row_count = rows;
    while (at < len) {
        size_t size;
        int row;

        if (len - at < 4u || region[at + 1u] == 0u || (size_t)region[at + 1u] * 4u > len - at) {
            a->bad = true;
            return;
        }
        size = (size_t)region[at + 1u] * 4u;
        row = row_of(a, region[at]);
        if (row >= 0 && region[at] == AT_BIDDING && !peer->prime_offered) {
            row = -1;
        }
        if (row < 0) {
            if (region[at] < AT_SKIPPABLE) {
                a->bad = true;
                return;
            }
        } else if (!shape_holds(peer->method, region[at], &region[at], size)) {
            a->bad = true;
            return;
        } else {
            if (a->count[row] == 0u) {
                a->at[row] = (uint16_t)(base + at);
                a->size[row] = (uint16_t)size;
            }
            if (a->count[row] < 0xFFu) {
                a->count[row]++;
            }
            if (region[at] == AT_KDF) {
                if (a->kdf_count == KDFS_OFFERED_MAX) {
                    a->bad = true;
                    return;
                }
                a->kdfs[a->kdf_count++] = (uint16_t)(((uint16_t)region[at + 2u] << 8) | region[at + 3u]);
            }
        }
        at += size;
    }
}

/* The table's column for the message: each attribute as often as its cell lets it be; nested ones only where they are. */
static bool table_holds(const urdos_eap_peer *peer, const attributes *a, unsigned message, bool inside)
{
    for (size_t i = 0; i < a->row_count; i++) {
        uint8_t n = a->count[i];
        uint8_t cell = a->rows[i].quantity[message - 1u];

        if (a->rows[i].type == AT_BIDDING && !peer->prime_offered) {
            continue;
        }
        if (a->rows[i].nested != inside) {
            if (n != 0u) {
                return false;
            }
            continue;
        }
        switch (cell) {
        case URDOS_EAP_Z:
            if (n != 0u) {
                return false;
            }
            break;
        case URDOS_EAP_O:
            if (n != 1u) {
                return false;
            }
            break;
        case URDOS_EAP_Q:
        case URDOS_EAP_F:
            if (n > 1u) {
                return false;
            }
            break;
        case URDOS_EAP_M:
            if (n == 0u) {
                return false;
            }
            break;
        default:
            break;
        }
    }
    return true;
}

static bool has(const attributes *a, uint8_t type)
{
    int row = row_of(a, type);

    return row >= 0 && a->count[row] != 0u;
}

/* The first attribute of a type: its octets in the packet. */
static const uint8_t *value_of(const attributes *a, const uint8_t *packet, uint8_t type, size_t *size)
{
    int row = row_of(a, type);

    if (row < 0 || a->count[row] == 0u) {
        return NULL;
    }
    if (size != NULL) {
        *size = a->size[row];
    }
    return &packet[a->at[row]];
}

/* ---- responses ---- */

typedef struct {
    uint8_t *p;
    size_t max;
    size_t at;
    bool full;
} writer;

static void put(writer *w, const void *data, size_t n)
{
    if (w->full || n > w->max - w->at) {
        w->full = true;
        return;
    }
    if (data != NULL) {
        memcpy(&w->p[w->at], data, n);
    } else {
        memset(&w->p[w->at], 0, n);
    }
    w->at += n;
}

static void put_byte(writer *w, uint8_t b)
{
    put(w, &b, 1u);
}

/* An attribute's Type, Length and the two octets after (reserved, or an actual length or a 16-bit value). */
static void put_head(writer *w, uint8_t type, size_t value_len, uint16_t first)
{
    put_byte(w, type);
    put_byte(w, (uint8_t)((value_len + 4u + 3u) / 4u));
    put_byte(w, (uint8_t)(first >> 8));
    put_byte(w, (uint8_t)first);
}

/* The response's EAP and EAP-AKA headers; the Length is written by finish(). */
static void begin_response(writer *w, uint8_t identifier, uint8_t type, uint8_t subtype)
{
    put_byte(w, EAP_RESPONSE);
    put_byte(w, identifier);
    put(w, NULL, 2u);
    put_byte(w, type);
    put_byte(w, subtype);
    put(w, NULL, 2u);
}

static size_t finish(writer *w)
{
    if (w->full || w->at < EAP_HEADER) {
        return 0;
    }
    w->p[2] = (uint8_t)(w->at >> 8);
    w->p[3] = (uint8_t)w->at;
    return w->at;
}

/* A value padded with zeros to four octets (AT_IDENTITY, AT_RES). */
static void put_padded(writer *w, const uint8_t *data, size_t n)
{
    put(w, data, n);
    put(w, NULL, (4u - n % 4u) % 4u);
}

/* EAP-Response/AKA-Client-Error with AT_CLIENT_ERROR_CODE 0, "unable to process packet" (clauses 6.3.1, 9.9 and 10.20). */
static uint16_t client_error(urdos_eap_conversation *c, uint8_t identifier, uint8_t *out, size_t max, size_t *out_len)
{
    writer w = { out, max, 0u, false };

    begin_response(&w, identifier, c->method, SUB_CLIENT_ERROR);
    put_head(&w, AT_CLIENT_ERROR_CODE, 0u, 0u);
    *out_len = finish(&w);
    c->state = STATE_FAILING;
    return (*out_len != 0u) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

/* EAP-Response/AKA-Authentication-Reject, no attribute (clause 9.5). */
static uint16_t reject(urdos_eap_conversation *c, uint8_t identifier, uint8_t *out, size_t max, size_t *out_len)
{
    writer w = { out, max, 0u, false };

    begin_response(&w, identifier, c->method, SUB_REJECT);
    *out_len = finish(&w);
    c->state = STATE_FAILING;
    return (*out_len != 0u) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
}

/* ---- the keys (RFC 4187 clause 7, RFC 9048 clauses 3.3 and 3.4) ---- */

static urdos_hash_kind kind_of(uint8_t method)
{
    return (method == URDOS_EAP_TYPE_AKA) ? URDOS_HASH_SHA1 : URDOS_HASH_SHA256;
}

static size_t k_aut_len(uint8_t method)
{
    return (method == URDOS_EAP_TYPE_AKA) ? 16u : 32u;
}

/* PRF' (RFC 9048 clause 3.4.1): T1 = HMAC-SHA-256(K, S | 0x01), Tn = HMAC-SHA-256(K, Tn-1 | S | n); S in pieces. */
#define S_PARTS_MAX 5u
static bool prf_prime(const uint8_t key[32], const urdos_hash_part *s, size_t s_count, uint8_t *out, size_t len)
{
    urdos_hash_part parts[S_PARTS_MAX + 2u];
    uint8_t t[URDOS_HASH_MAX];
    uint8_t n = 1u;
    size_t done = 0;
    bool ok = s_count <= S_PARTS_MAX;

    while (ok && done < len) {
        size_t count = 0;
        size_t take;

        if (n > 1u) {
            parts[count].data = t;
            parts[count++].len = 32u;
        }
        for (size_t i = 0; i < s_count; i++) {
            parts[count++] = s[i];
        }
        parts[count].data = &n;
        parts[count++].len = 1u;
        ok = urdos_hmac_parts(URDOS_HASH_SHA256, key, 32u, parts, count, t);
        take = (len - done < 32u) ? len - done : 32u;
        if (ok) {
            memcpy(&out[done], t, take);
        }
        done += take;
        n++;
    }
    urdos_wipe(t, sizeof(t));
    return ok;
}

/*
 * The keys of a full authentication: EAP-AKA, MK = SHA1(Identity|IK|CK), PRF(MK) = K_encr | K_aut | MSK | EMSK; EAP-AKA',
 * CK' | IK' = HMAC-SHA-256(CK | IK, FC | network name | its length | SQN xor AK | '00 06') ("the 128 most significant
 * bits are identified with CK'", TS 33.402 Annex A.2) and MK = PRF'(IK'|CK', "EAP-AKA'"|Identity) = K_encr | K_aut | K_re |
 * MSK | EMSK. `out` gets 160 (EAP-AKA) or 208 (EAP-AKA') octets; c->session the EAP-AKA' IK'|CK' for the end.
 */
#define FULL_KEYS_MAX 208u
static bool full_keys(urdos_eap_conversation *c, const urdos_aka_vector *v, const uint8_t autn[URDOS_AKA_AUTN_LEN], const uint8_t *name,
                      size_t name_len, uint8_t out[FULL_KEYS_MAX])
{
    bool ok;

    if (c->method == URDOS_EAP_TYPE_AKA) {
        urdos_hash_stream h;
        uint8_t mk[URDOS_HASH_MAX];

        ok = urdos_hash_begin(&h, URDOS_HASH_SHA1) && urdos_hash_add(&h, URDOS_HASH_SHA1, c->identity, c->identity_len) &&
             urdos_hash_add(&h, URDOS_HASH_SHA1, v->ik, URDOS_AKA_IK_LEN) && urdos_hash_add(&h, URDOS_HASH_SHA1, v->ck, URDOS_AKA_CK_LEN) &&
             urdos_hash_peek(&h, URDOS_HASH_SHA1, mk) && urdos_fips186_prf(mk, out, 160u);
        memset(c->keys.master, 0, sizeof(c->keys.master));
        memcpy(c->keys.master, mk, URDOS_SHA1_LEN);
        urdos_wipe(&h, sizeof(h));
        urdos_wipe(mk, sizeof(mk));
    } else {
        uint8_t key[URDOS_AKA_CK_LEN + URDOS_AKA_IK_LEN];
        uint8_t ck_ik[URDOS_HASH_MAX];
        uint8_t fc = FC_CK_IK_PRIME;
        uint8_t l0[2] = { (uint8_t)(name_len >> 8), (uint8_t)name_len };
        static const uint8_t l1[2] = { 0x00u, 0x06u };
        urdos_hash_part s[5] = { { &fc, 1u }, { name, name_len }, { l0, 2u }, { autn, 6u }, { l1, 2u } };
        urdos_hash_part label[2] = { { (const uint8_t *)"EAP-AKA'", 8u }, { c->identity, c->identity_len } };

        memcpy(key, v->ck, URDOS_AKA_CK_LEN);
        memcpy(&key[URDOS_AKA_CK_LEN], v->ik, URDOS_AKA_IK_LEN);
        ok = urdos_hmac_parts(URDOS_HASH_SHA256, key, sizeof(key), s, 5u, ck_ik);
        /* IK' | CK': the second half of the output, then the first. */
        memcpy(c->session, &ck_ik[16], 16u);
        memcpy(&c->session[16], ck_ik, 16u);
        ok = ok && prf_prime(c->session, label, 2u, out, FULL_KEYS_MAX);
        if (ok) {
            memcpy(c->keys.master, &out[48], 32u);
        }
        urdos_wipe(key, sizeof(key));
        urdos_wipe(ck_ik, sizeof(ck_ik));
    }
    if (ok) {
        memcpy(c->keys.k_encr, out, 16u);
        memset(c->keys.k_aut, 0, sizeof(c->keys.k_aut));
        memcpy(c->keys.k_aut, &out[16], k_aut_len(c->method));
        c->keys.method = c->method;
        /* "On full authentication, both the server and the peer initialize the counter to one" (clause 5.1). */
        c->keys.counter = 1u;
    }
    return ok;
}

/*
 * MSK and EMSK at the end. Full authentication: the PRF's octets after K_encr and K_aut (EAP-AKA), PRF' after K_re
 * (EAP-AKA'). Fast re-authentication: EAP-AKA, XKEY' = SHA1(Identity|counter|NONCE_S|MK), PRF(XKEY') = MSK | EMSK;
 * EAP-AKA', MK = PRF'(K_re, "EAP-AKA' re-auth"|Identity|counter|NONCE_S) = MSK | EMSK.
 */
static bool end_keys(const urdos_eap_conversation *c, uint8_t keys[2u * URDOS_EAP_MSK_LEN])
{
    uint8_t all[FULL_KEYS_MAX];
    uint8_t counter[2] = { (uint8_t)(c->counter >> 8), (uint8_t)c->counter };
    bool ok;

    if ((c->flags & FLAG_REAUTHED) != 0u) {
        if (c->method == URDOS_EAP_TYPE_AKA) {
            urdos_hash_stream h;
            uint8_t xkey[URDOS_HASH_MAX];

            ok = urdos_hash_begin(&h, URDOS_HASH_SHA1) && urdos_hash_add(&h, URDOS_HASH_SHA1, c->identity, c->identity_len) &&
                 urdos_hash_add(&h, URDOS_HASH_SHA1, counter, 2u) && urdos_hash_add(&h, URDOS_HASH_SHA1, c->session, 16u) &&
                 urdos_hash_add(&h, URDOS_HASH_SHA1, c->keys.master, URDOS_SHA1_LEN) && urdos_hash_peek(&h, URDOS_HASH_SHA1, xkey) &&
                 urdos_fips186_prf(xkey, keys, 2u * URDOS_EAP_MSK_LEN);
            urdos_wipe(&h, sizeof(h));
            urdos_wipe(xkey, sizeof(xkey));
        } else {
            urdos_hash_part s[4] = { { (const uint8_t *)"EAP-AKA' re-auth", 16u }, { c->identity, c->identity_len }, { counter, 2u }, { c->session, 16u } };

            ok = prf_prime(c->keys.master, s, 4u, keys, 2u * URDOS_EAP_MSK_LEN);
        }
        return ok;
    }
    if (c->method == URDOS_EAP_TYPE_AKA) {
        ok = urdos_fips186_prf(c->keys.master, all, 160u);
        memcpy(keys, &all[32], 2u * URDOS_EAP_MSK_LEN);
    } else {
        urdos_hash_part label[2] = { { (const uint8_t *)"EAP-AKA'", 8u }, { c->identity, c->identity_len } };

        ok = prf_prime(c->session, label, 2u, all, FULL_KEYS_MAX);
        memcpy(keys, &all[80], 2u * URDOS_EAP_MSK_LEN);
    }
    urdos_wipe(all, sizeof(all));
    return ok;
}

/* AT_MAC (clause 10.15; HMAC-SHA1-128 or HMAC-SHA-256-128, RFC 9048 clause 3.4.2): over the packet with the MAC's value as zeros, then `extra`. */
static bool packet_mac(const urdos_eap_conversation *c, const uint8_t *packet, size_t len, size_t mac_value_at, const uint8_t *extra, size_t extra_len,
                       uint8_t mac[MAC_LEN])
{
    urdos_hash_part parts[4] = { { packet, mac_value_at }, { NULL, MAC_LEN }, { &packet[mac_value_at + MAC_LEN], len - mac_value_at - MAC_LEN },
                                 { extra, extra_len } };
    uint8_t full[URDOS_HASH_MAX];
    bool ok = mac_value_at + MAC_LEN <= len &&
              urdos_hmac_parts(kind_of(c->method), c->keys.k_aut, k_aut_len(c->method), parts, (extra != NULL) ? 4u : 3u, full);

    memcpy(mac, full, MAC_LEN);
    urdos_wipe(full, sizeof(full));
    return ok;
}

/* A received AT_MAC holds. */
static bool mac_holds(const urdos_eap_conversation *c, const attributes *a, const uint8_t *packet, size_t len, const uint8_t *extra, size_t extra_len)
{
    const uint8_t *at = value_of(a, packet, AT_MAC, NULL);
    uint8_t mac[MAC_LEN];
    bool same;

    if (at == NULL) {
        return false;
    }
    same = packet_mac(c, packet, len, (size_t)(at - packet) + RAND_AT, extra, extra_len, mac) && urdos_same_octets(mac, &at[RAND_AT], MAC_LEN);
    urdos_wipe(mac, sizeof(mac));
    return same;
}

/* AT_MAC last in the response: its place written as zeros, then its value over the packet and `extra`. */
static size_t close_with_mac(const urdos_eap_conversation *c, writer *w, const uint8_t *extra, size_t extra_len)
{
    size_t len;
    size_t value_at;

    put_head(w, AT_MAC, MAC_LEN, 0u);
    value_at = w->at;
    put(w, NULL, MAC_LEN);
    len = finish(w);
    if (len == 0u || !packet_mac(c, w->p, len, value_at, extra, extra_len, &w->p[value_at])) {
        return 0;
    }
    return len;
}

/* AT_CHECKCODE of the peer: the hash of the AKA-Identity rounds, or nothing when there were none (clause 10.13). */
static bool put_checkcode(const urdos_eap_conversation *c, writer *w)
{
    uint8_t code[URDOS_HASH_MAX];
    size_t n = urdos_hash_len(kind_of(c->method));

    if ((c->flags & FLAG_CHECKCODE) == 0u) {
        put_head(w, AT_CHECKCODE, 0u, 0u);
        return true;
    }
    if (!urdos_hash_peek(&c->checkcode, kind_of(c->method), code)) {
        return false;
    }
    put_head(w, AT_CHECKCODE, n, 0u);
    put(w, code, n);
    return true;
}

/* A received AT_CHECKCODE against the peer's own (clause 10.13: "the receiver MUST check that the checkcode is correct"). */
static bool checkcode_holds(const urdos_eap_conversation *c, const attributes *a, const uint8_t *packet)
{
    size_t size = 0;
    const uint8_t *at = value_of(a, packet, AT_CHECKCODE, &size);
    uint8_t code[URDOS_HASH_MAX];

    if (at == NULL) {
        return true;
    }
    if (size == 4u) {
        /* "the attribute indicates that no EAP/AKA-Identity messages were exchanged". */
        return (c->flags & FLAG_CHECKCODE) == 0u;
    }
    return (c->flags & FLAG_CHECKCODE) != 0u && urdos_hash_peek(&c->checkcode, kind_of(c->method), code) &&
           memcmp(code, &at[4], size - 4u) == 0;
}

/*
 * AT_ENCR_DATA (clause 10.12): AES-128 in CBC mode with K_encr and AT_IV's vector. The card's CBC chains from zero, so
 * the first block is put right by the vector after (decryption) or before (encryption).
 */
static bool encrypted(const uint8_t k_encr[16], const uint8_t iv[16], bool decrypt, const uint8_t *in, size_t len, uint8_t *out)
{
    uint8_t first[URDOS_AES_BLOCK];
    bool ok;

    if (len == 0u || len % URDOS_AES_BLOCK != 0u) {
        return false;
    }
    if (decrypt) {
        ok = urdos_aes_cbc(k_encr, 16u, true, in, len, out);
        for (size_t i = 0; ok && i < URDOS_AES_BLOCK; i++) {
            out[i] ^= iv[i];
        }
        return ok;
    }
    for (size_t i = 0; i < URDOS_AES_BLOCK; i++) {
        first[i] = (uint8_t)(in[i] ^ iv[i]);
    }
    if (out != in) {
        memmove(out, in, len);
    }
    memcpy(out, first, URDOS_AES_BLOCK);
    ok = urdos_aes_cbc(k_encr, 16u, false, out, len, out);
    urdos_wipe(first, sizeof(first));
    return ok;
}

/* The nested attributes of a request's AT_ENCR_DATA, decrypted into `plain` (at most PLAINTEXT_MAX); false when they do not read. */
static bool open_encrypted(const urdos_eap_peer *peer, const urdos_eap_conversation *c, const attributes *a, const uint8_t *packet, unsigned message,
                           uint8_t plain[PLAINTEXT_MAX], size_t *plain_len, attributes *nested)
{
    size_t size = 0;
    const uint8_t *data = value_of(a, packet, AT_ENCR_DATA, &size);
    const uint8_t *iv = value_of(a, packet, AT_IV, NULL);

    if (data == NULL || iv == NULL || size - 4u > PLAINTEXT_MAX) {
        return false;
    }
    *plain_len = size - 4u;
    if (!encrypted(c->keys.k_encr, &iv[RAND_AT], true, &data[4], *plain_len, plain)) {
        return false;
    }
    parse(peer, plain, *plain_len, 0u, nested);
    return !nested->bad && table_holds(peer, nested, message, true);
}

/*
 * Whether a challenge's AT_ENCR_DATA is one this card reads: "the peer MAY ignore the AT_ENCR_DATA attribute and always
 * use the permanent identity" (RFC 4187 clause 4.1.1.8), which it does for one longer than PLAINTEXT_MAX.
 */
static bool encrypted_readable(const attributes *a)
{
    int row = row_of(a, AT_ENCR_DATA);

    return row >= 0 && a->count[row] != 0u && a->size[row] - 4u <= PLAINTEXT_MAX;
}

/* The response's AT_IV and AT_ENCR_DATA of AT_COUNTER (and AT_COUNTER_TOO_SMALL), padded to the block (clause 10.12). */
static bool put_encrypted_counter(const urdos_eap_peer *peer, const urdos_eap_conversation *c, writer *w, uint16_t counter, bool too_small)
{
    uint8_t iv[URDOS_AES_BLOCK];
    uint8_t plain[URDOS_AES_BLOCK];
    size_t n = 0;
    bool ok;

    /* "The sender of the AT_IV attribute chooses the initialization vector at random." */
    if (urdos_card_random(peer->card, iv, sizeof(iv)) != URDOS_SW_OK) {
        return false;
    }
    if (too_small) {
        plain[n++] = AT_COUNTER_TOO_SMALL;
        plain[n++] = 1u;
        plain[n++] = 0u;
        plain[n++] = 0u;
    }
    plain[n++] = AT_COUNTER;
    plain[n++] = 1u;
    plain[n++] = (uint8_t)(counter >> 8);
    plain[n++] = (uint8_t)counter;
    /* AT_PADDING to sixteen: its Type, Length and zeros. */
    plain[n] = AT_PADDING;
    plain[n + 1u] = (uint8_t)((sizeof(plain) - n) / 4u);
    memset(&plain[n + 2u], 0, sizeof(plain) - n - 2u);
    ok = encrypted(c->keys.k_encr, iv, false, plain, sizeof(plain), plain);
    put_head(w, AT_IV, URDOS_AES_BLOCK, 0u);
    put(w, iv, sizeof(iv));
    put_head(w, AT_ENCR_DATA, sizeof(plain), 0u);
    put(w, plain, sizeof(plain));
    urdos_wipe(plain, sizeof(plain));
    return ok;
}

/* ---- the AKA run (TCA v3.4.1 clause 8.4.2: the application's parameters; the accepted SEQ kept, TS 33.102 Annex C.2.2) ---- */

static urdos_aka_result run_aka(urdos_fs *fs, urdos_node adf, const uint8_t rand[URDOS_AKA_RAND_LEN], const uint8_t autn[URDOS_AKA_AUTN_LEN],
                                urdos_aka_vector *v)
{
    urdos_aka_binding binding;
    uint8_t parameters[URDOS_AKA_MILENAGE_SIZE];
    uint8_t array[URDOS_SQN_ARRAY];
    uint8_t entry[URDOS_SQN_LEN];
    uint8_t index = 0u;
    uint16_t rules_at = 0u;
    urdos_aka_result result;

    if (!urdos_aka_resolve(fs, adf, &binding)) {
        return URDOS_AKA_UNUSABLE;
    }
    if (binding.info.variant == URDOS_AKA_USIM_TEST) {
        uint8_t res_len = urdos_aka_res_len(binding.info.variant, binding.info.options);

        if (binding.info.size != URDOS_AKA_KEY_LEN || res_len == 0u || !urdos_fs_object_read(fs, binding.key, parameters, URDOS_AKA_KEY_LEN)) {
            return URDOS_AKA_UNUSABLE;
        }
        result = urdos_aka_test_run(parameters, res_len, rand, autn, v);
        urdos_wipe(parameters, sizeof(parameters));
        return result;
    }
    if (!((binding.info.variant == URDOS_AKA_MILENAGE && binding.info.size == URDOS_AKA_MILENAGE_SIZE) ||
          (binding.info.variant == URDOS_AKA_TUAK && binding.info.size == URDOS_AKA_TUAK_SIZE)) ||
        binding.numbers == URDOS_OBJECT_NONE || !urdos_fs_object_read(fs, binding.key, parameters, binding.info.size) ||
        !urdos_fs_object_read(fs, binding.numbers, array, sizeof(array))) {
        urdos_wipe(parameters, sizeof(parameters));
        return URDOS_AKA_UNUSABLE;
    }
    if (binding.mapped && urdos_aka_rules_at(binding.info.variant, &rules_at)) {
        memcpy(&parameters[rules_at], binding.rules, URDOS_AKA_RULES_LEN);
    }
    /*
     * The run flags of the USIM's AUTHENTICATE (URDOS_AKA_RUN_ENHANCED_SQN,
     * EF eAKA's enhanced SQN calculation) are left clear here: AUTS with f5*.
     */
    result = (binding.info.variant == URDOS_AKA_TUAK) ? urdos_aka_tuak_run(0u, binding.info.options, parameters, array, rand, autn, v, &index, entry)
                                                     : urdos_aka_milenage_run(0u, parameters, array, rand, autn, v, &index, entry);
    urdos_wipe(parameters, sizeof(parameters));
    if (result == URDOS_AKA_ACCEPTED &&
        !urdos_fs_object_write(fs, binding.numbers, (uint16_t)((uint16_t)index * URDOS_SQN_LEN), entry, sizeof(entry))) {
        urdos_wipe(v, sizeof(*v));
        return URDOS_AKA_UNUSABLE;
    }
    return result;
}

/*
 * The authentication counter of the profile, "the accumulated number of Authenticate
 * Commands for all the NAA" (TCA v3.4.1 clause 8.4.2): the same object and rule as the
 * USIM's AUTHENTICATE (core/src/cmd_authenticate.c), counted where the AKA algorithm runs.
 */
static uint16_t count_authentication(urdos_fs *fs)
{
    urdos_object object = urdos_fs_object_find(fs, URDOS_OBJECT_AUTH_COUNT, urdos_fs_mf(fs));
    uint8_t raw[6];
    uint32_t limit;
    uint32_t count;

    if (object == URDOS_OBJECT_NONE) {
        return URDOS_SW_OK;
    }
    if (!urdos_fs_object_read(fs, object, raw, sizeof(raw))) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    limit = ((uint32_t)raw[0] << 16) | ((uint32_t)raw[1] << 8) | raw[2];
    count = ((uint32_t)raw[3] << 16) | ((uint32_t)raw[4] << 8) | raw[5];
    /* "Once the actual number of Authenticate commands reaches the defined value the command should fail and return '6F00'h". */
    if (count >= limit) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    count++;
    raw[3] = (uint8_t)(count >> 16);
    raw[4] = (uint8_t)(count >> 8);
    raw[5] = (uint8_t)count;
    return urdos_fs_object_write(fs, object, 3u, &raw[3], 3u) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

/*
 * The network name check of RFC 9048 clause 3.1 (as TCA v3.4.1 clause 8.4.2 asks it of the SSIM): "each name is broken
 * down to the fields separated by colons. If one of the names has more colons and fields than the other one, the
 * additional fields are ignored. The remaining sequences of fields are compared".
 */
static bool names_match(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
    size_t i = 0;

    while (i < a_len && i < b_len) {
        if (a[i] != b[i]) {
            return false;
        }
        i++;
    }
    /* One name ended: it matches when it ended at a field's end, where the other has a colon or ends too. */
    return (i == a_len || a[i] == ':') && (i == b_len || b[i] == ':');
}

/* The KDF to answer with: the first offered if taken; else the first other offered that is (RFC 9048 clause 3.2). */
static uint16_t kdf_chosen(const urdos_eap_peer *peer, const attributes *a, bool *negotiate)
{
    *negotiate = false;
    for (uint8_t i = 0; i < a->kdf_count; i++) {
        /* "The peer fails the authentication also if there are any duplicate values within the list" (but the one asked for). */
        for (uint8_t j = (uint8_t)(i + 1u); j < a->kdf_count; j++) {
            if (a->kdfs[i] == a->kdfs[j] && !(i == 0u && a->kdf_count > 1u)) {
                return 0u;
            }
        }
    }
    for (uint8_t i = 0; i < a->kdf_count; i++) {
        /* Value 1 is the one KDF the RFC defines, the one this peer computes; the application's list says whether it takes it. */
        if (a->kdfs[i] == KDF_DEFAULT && (peer->kdfs == NULL || memchr(peer->kdfs, KDF_DEFAULT, peer->kdf_count) != NULL)) {
            *negotiate = i != 0u;
            return a->kdfs[i];
        }
    }
    return 0u;
}

/* ---- the messages ---- */

/* The identity the conversation goes on with: what it said, else the permanent one (RFC 9048 clause 5.3.1: else "outside EAP"). */
static bool identity_known(const urdos_eap_peer *peer, urdos_eap_conversation *c)
{
    if ((c->flags & FLAG_IDENTITY) != 0u) {
        return true;
    }
    if (peer->identity == NULL || !peer->identity(peer->ctx, URDOS_EAP_ID_PERMANENT, c->identity, &c->identity_len)) {
        return false;
    }
    c->identity_kind = URDOS_EAP_ID_PERMANENT;
    c->flags |= FLAG_IDENTITY;
    return true;
}

/* An identity of a kind, its state loaded for a fast re-authentication one. */
static bool identity_of_kind(const urdos_eap_peer *peer, urdos_eap_conversation *c, urdos_eap_identity_kind kind)
{
    urdos_eap_reauth state;
    bool ok;

    if (peer->identity == NULL) {
        return false;
    }
    if (kind == URDOS_EAP_ID_REAUTH) {
        if (peer->reauth_load == NULL || !peer->reauth_load(peer->ctx, &state) || state.method != peer->method) {
            urdos_wipe(&state, sizeof(state));
            return false;
        }
        ok = peer->identity(peer->ctx, kind, c->identity, &c->identity_len);
        if (ok) {
            c->keys = state;
            c->flags |= FLAG_REAUTH;
        }
        urdos_wipe(&state, sizeof(state));
    } else {
        ok = peer->identity(peer->ctx, kind, c->identity, &c->identity_len);
    }
    if (ok) {
        c->identity_kind = (uint8_t)kind;
        c->flags |= FLAG_IDENTITY;
    }
    return ok;
}

/* A fast re-authentication identity sent is discarded (clause 4.1.1.8: "MUST discard ... even if the authentication exchange was not completed"). */
static uint16_t identity_sent(const urdos_eap_peer *peer, const urdos_eap_conversation *c)
{
    if (c->identity_kind == URDOS_EAP_ID_REAUTH && peer->reauth_used != NULL) {
        return peer->reauth_used(peer->ctx);
    }
    return URDOS_SW_OK;
}

/* EAP-Request/AKA-Identity (clauses 4.1.5 and 9.1): EAP-Response/AKA-Identity with AT_IDENTITY (clause 9.2). */
static uint16_t identity_request(const urdos_eap_peer *peer, urdos_eap_conversation *c, const uint8_t *packet, size_t len, const attributes *a,
                                 uint8_t *out, size_t max, size_t *out_len)
{
    uint8_t which = 0u;
    unsigned requests = 0u;
    writer w = { out, max, 0u, false };
    bool found = false;

    if (has(a, AT_PERMANENT_ID_REQ)) {
        which = AT_PERMANENT_ID_REQ;
        requests++;
    }
    if (has(a, AT_FULLAUTH_ID_REQ)) {
        which = AT_FULLAUTH_ID_REQ;
        requests++;
    }
    if (has(a, AT_ANY_ID_REQ)) {
        which = AT_ANY_ID_REQ;
        requests++;
    }
    /*
     * "The server MUST include one of the following identity requesting attributes ... mutually exclusive" (9.1); "the
     * peer MUST NOT respond to more than three EAP-Request/AKA-Identity messages"; "AT_ANY_ID_REQ MUST NOT be used in the
     * second or third"; "AT_FULLAUTH_ID_REQ MUST NOT be used if the previous EAP-Request/AKA-Identity included
     * AT_PERMANENT_ID_REQ"; after AT_PERMANENT_ID_REQ no new one, after AT_FULLAUTH_ID_REQ none of the two others but the
     * permanent (4.1.5, 9.1). One that breaks them, or one after a challenge round, is unexpected (6.3.1).
     */
    if (requests != 1u || c->state == STATE_AUTHENTICATED || c->state == STATE_SUCCESS_NOTED || c->rounds >= ROUNDS_MAX ||
        (c->rounds != 0u && (which == AT_ANY_ID_REQ || c->last_request == AT_PERMANENT_ID_REQ ||
                             (c->last_request == AT_FULLAUTH_ID_REQ && which == AT_FULLAUTH_ID_REQ)))) {
        return client_error(c, packet[1], out, max, out_len);
    }
    /* A new round does not go on with a fast re-authentication's state the previous round loaded: it was discarded. */
    if ((c->flags & FLAG_REAUTH) != 0u) {
        c->flags &= (uint16_t)~FLAG_REAUTH;
        urdos_wipe(&c->keys, sizeof(c->keys));
    }
    /*
     * Clause 4.1.5: AT_ANY_ID_REQ: the fast re-authentication identity, else a pseudonym, else the permanent one;
     * AT_FULLAUTH_ID_REQ: a pseudonym, else the permanent one; AT_PERMANENT_ID_REQ: the permanent one, which this peer
     * gives even when it has a pseudonym (the "liberal" peer of clause 4.1.6).
     */
    if (which == AT_ANY_ID_REQ) {
        found = identity_of_kind(peer, c, URDOS_EAP_ID_REAUTH);
    }
    if (!found && which != AT_PERMANENT_ID_REQ) {
        found = identity_of_kind(peer, c, URDOS_EAP_ID_PSEUDONYM);
    }
    if (!found) {
        found = identity_of_kind(peer, c, URDOS_EAP_ID_PERMANENT);
    }
    if (!found) {
        /* No identity of any kind: "unable to process packet". */
        return client_error(c, packet[1], out, max, out_len);
    }
    begin_response(&w, packet[1], c->method, SUB_IDENTITY);
    put_head(&w, AT_IDENTITY, c->identity_len, c->identity_len);
    put_padded(&w, c->identity, c->identity_len);
    *out_len = finish(&w);
    if (*out_len == 0u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /*
     * AT_CHECKCODE's hash over "all EAP-Request/AKA-Identity and EAP-Response/AKA-Identity packets ... in the order that
     * they were transmitted", "as-is" (clause 10.13). A retransmitted Request is the terminal's EAP layer's to drop
     * (TS 102 310 v9.1 clause 4), so every one that reaches the card is a round.
     */
    if ((c->flags & FLAG_CHECKCODE) == 0u) {
        if (!urdos_hash_begin(&c->checkcode, kind_of(c->method))) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        c->flags |= FLAG_CHECKCODE;
    }
    if (!urdos_hash_add(&c->checkcode, kind_of(c->method), packet, len) || !urdos_hash_add(&c->checkcode, kind_of(c->method), out, *out_len)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    c->rounds++;
    c->last_request = which;
    c->state = STATE_IDENTITY;
    return identity_sent(peer, c);
}

/* EAP-Request/AKA-Challenge (clause 9.3; RFC 9048 clause 3): the response (clause 9.4), a reject, a synchronisation failure. */
static uint16_t challenge(const urdos_eap_peer *peer, urdos_eap_conversation *c, const uint8_t *packet, size_t len, const attributes *a,
                          uint8_t *out, size_t max, size_t *out_len, bool *answered)
{
    const uint8_t *rand = value_of(a, packet, AT_RAND, NULL);
    const uint8_t *autn = value_of(a, packet, AT_AUTN, NULL);
    const uint8_t *name = NULL;
    size_t name_len = 0;
    uint8_t keys[FULL_KEYS_MAX];
    uint8_t plain[PLAINTEXT_MAX];
    size_t plain_len = 0;
    attributes nested;
    urdos_eap_kept kept;
    urdos_aka_vector v;
    urdos_aka_result result;
    writer w = { out, max, 0u, false };
    uint16_t sw;
    uint16_t kdf = 0u;
    bool negotiate = false;

    *answered = false;
    /* A challenge after a successful round is unexpected (6.3.1); AT_IV "if and only if" AT_ENCR_DATA (10.12). */
    if (c->state == STATE_AUTHENTICATED || c->state == STATE_SUCCESS_NOTED || !table_holds(peer, a, MSG_CHALLENGE_REQ, false) ||
        has(a, AT_IV) != has(a, AT_ENCR_DATA)) {
        return client_error(c, packet[1], out, max, out_len);
    }
    if (c->method == URDOS_EAP_TYPE_AKA_PRIME) {
        size_t size = 0;
        const uint8_t *input = value_of(a, packet, AT_KDF_INPUT, &size);

        name = &input[4];
        name_len = ((size_t)input[2] << 8) | input[3];
        kdf = kdf_chosen(peer, a, &negotiate);
        if (kdf != 0u && negotiate) {
            /* "responding with the EAP-Response/AKA'-Challenge message that contains only one attribute, AT_KDF" (3.2). */
            begin_response(&w, packet[1], c->method, SUB_CHALLENGE);
            put_head(&w, AT_KDF, 0u, kdf);
            *out_len = finish(&w);
            return (*out_len != 0u) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
        }
        /*
         * "If the AT_KDF_INPUT attribute is empty, the peer behaves as if AUTN had been incorrect", as for no KDF it takes,
         * a network name other than the application's, and the AMF separation bit not 1 (RFC 9048 3.1 to 3.3).
         */
        if (kdf == 0u || name_len == 0u || (peer->name_given && !names_match(name, name_len, peer->name, peer->name_len)) ||
            (autn[RAND_AT + AUTN_AMF_AT] & AMF_SEPARATION) == 0u) {
            return reject(c, packet[1], out, max, out_len);
        }
    }
    /* No identity to derive the keys with: "unable to process packet". */
    if (!identity_known(peer, c)) {
        return client_error(c, packet[1], out, max, out_len);
    }
    sw = count_authentication(peer->card->fs);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* "the peer MUST process AT_RAND and AT_AUTN before processing other attributes" (9.3). */
    result = run_aka(peer->card->fs, peer->adf, &rand[RAND_AT], &autn[RAND_AT], &v);
    if (result == URDOS_AKA_MAC_FAILURE) {
        return reject(c, packet[1], out, max, out_len);
    }
    if (result == URDOS_AKA_SYNC_FAILURE) {
        /* AT_AUTS (10.9) and, for EAP-AKA', "a copy the AT_KDF attributes as they appeared" (RFC 9048 3.2). */
        begin_response(&w, packet[1], c->method, SUB_SYNC_FAILURE);
        put_byte(&w, AT_AUTS);
        put_byte(&w, 4u);
        put(&w, v.auts, URDOS_AKA_AUTS_LEN);
        for (uint8_t i = 0; i < a->kdf_count; i++) {
            put_head(&w, AT_KDF, 0u, a->kdfs[i]);
        }
        *out_len = finish(&w);
        urdos_wipe(&v, sizeof(v));
        return (*out_len != 0u) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (result != URDOS_AKA_ACCEPTED) {
        urdos_wipe(&v, sizeof(v));
        return (result == URDOS_AKA_UNUSABLE) ? URDOS_SW_TECHNICAL_PROBLEM : URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    if (!full_keys(c, &v, &autn[RAND_AT], name, name_len, keys)) {
        urdos_wipe(&v, sizeof(v));
        urdos_wipe(keys, sizeof(keys));
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    urdos_wipe(keys, sizeof(keys));
    /*
     * "If the peer ... determines that AT_MAC is incorrect" a Client-Error, as for a checkcode that is not the peer's own
     * (10.13), and for encrypted data that does not read (10.12, its padding included). AT_BIDDING, protected by the MAC:
     * "If it turns out that both the server and peer would have been able to use EAP-AKA' ... the peer behaves as if AUTN
     * had been incorrect" (RFC 9048 clause 4).
     */
    if (!mac_holds(c, a, packet, len, NULL, 0u) || !checkcode_holds(c, a, packet) ||
        (has(a, AT_ENCR_DATA) && encrypted_readable(a) && !open_encrypted(peer, c, a, packet, MSG_CHALLENGE_REQ, plain, &plain_len, &nested))) {
        urdos_wipe(&v, sizeof(v));
        urdos_wipe(plain, sizeof(plain));
        return client_error(c, packet[1], out, max, out_len);
    }
    if (has(a, AT_BIDDING) && (value_of(a, packet, AT_BIDDING, NULL)[2] & BIDDING_D) != 0u) {
        urdos_wipe(&v, sizeof(v));
        urdos_wipe(plain, sizeof(plain));
        return reject(c, packet[1], out, max, out_len);
    }
    /* AT_RESULT_IND: this peer wants protected success indications too (6.2). */
    if (has(a, AT_RESULT_IND)) {
        c->flags |= FLAG_RESULT_IND;
    }
    /* AT_RES: its length in bits, RES padded; AT_CHECKCODE when the server sent one; AT_RESULT_IND; AT_MAC. */
    begin_response(&w, packet[1], c->method, SUB_CHALLENGE);
    put_head(&w, AT_RES, v.res_len, (uint16_t)(v.res_len * 8u));
    put_padded(&w, v.res, v.res_len);
    urdos_wipe(&v, sizeof(v));
    if (has(a, AT_CHECKCODE) && !put_checkcode(c, &w)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if ((c->flags & FLAG_RESULT_IND) != 0u) {
        put_head(&w, AT_RESULT_IND, 0u, 0u);
    }
    *out_len = close_with_mac(c, &w, NULL, 0u);
    if (*out_len == 0u) {
        urdos_wipe(plain, sizeof(plain));
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    c->state = STATE_AUTHENTICATED;
    c->flags &= (uint16_t)~(FLAG_REAUTH | FLAG_REAUTHED);
    /* What the encrypted data gave, to keep: the next pseudonym and the next fast re-authentication identity (4.1.1.8, 5.3). */
    memset(&kept, 0, sizeof(kept));
    kept.state = &c->keys;
    if (plain_len != 0u) {
        const uint8_t *p = value_of(&nested, plain, AT_NEXT_PSEUDONYM, NULL);
        const uint8_t *r = value_of(&nested, plain, AT_NEXT_REAUTH_ID, NULL);

        if (p != NULL) {
            kept.pseudonym = &p[4];
            kept.pseudonym_len = ((size_t)p[2] << 8) | p[3];
        }
        if (r != NULL) {
            kept.reauth_id = &r[4];
            kept.reauth_id_len = ((size_t)r[2] << 8) | r[3];
        }
    }
    sw = (peer->keep != NULL) ? peer->keep(peer->ctx, &kept) : URDOS_SW_OK;
    urdos_wipe(plain, sizeof(plain));
    *answered = sw == URDOS_SW_OK;
    return sw;
}

/* EAP-Request/AKA-Notification (clauses 6 and 9.10): EAP-Response/AKA-Notification (9.11). */
static uint16_t notification(const urdos_eap_peer *peer, urdos_eap_conversation *c, const uint8_t *packet, size_t len, const attributes *a,
                             uint8_t *out, size_t max, size_t *out_len)
{
    const uint8_t *n = value_of(a, packet, AT_NOTIFICATION, NULL);
    uint16_t code;
    bool after = c->state == STATE_AUTHENTICATED;
    writer w = { out, max, 0u, false };
    uint8_t plain[PLAINTEXT_MAX];
    size_t plain_len = 0;
    attributes nested;

    if (!table_holds(peer, a, MSG_NOTIFICATION_REQ, false) || has(a, AT_IV) != has(a, AT_ENCR_DATA) || n == NULL) {
        return client_error(c, packet[1], out, max, out_len);
    }
    code = (uint16_t)(((uint16_t)n[2] << 8) | n[3]);
    /*
     * "MUST NOT include more than one EAP-AKA notification round"; "if the P bit is set to one, then the S bit MUST be set
     * to zero"; P 0 "only after a successful EAP/AKA-Challenge round ... or ... EAP/AKA-Reauthentication round", with AT_MAC
     * (9.10), and in a fast re-authentication the encrypted AT_COUNTER of that round; P 1 "only ... before", without
     * AT_MAC; "Success" (32768) only when both sides gave AT_RESULT_IND (6.2).
     */
    if ((c->flags & FLAG_NOTIFIED) != 0u || ((code & NOTIFY_P) != 0u && (code & NOTIFY_S) != 0u) ||
        ((code & NOTIFY_P) == 0u && (!after || !has(a, AT_MAC))) || ((code & NOTIFY_P) != 0u && (after || has(a, AT_MAC) || has(a, AT_ENCR_DATA))) ||
        (code == NOTIFY_SUCCESS && (c->flags & FLAG_RESULT_IND) == 0u)) {
        return client_error(c, packet[1], out, max, out_len);
    }
    if ((code & NOTIFY_P) == 0u) {
        if (!mac_holds(c, a, packet, len, NULL, 0u)) {
            return client_error(c, packet[1], out, max, out_len);
        }
        if ((c->flags & FLAG_REAUTHED) != 0u) {
            const uint8_t *counter;

            if (!has(a, AT_ENCR_DATA) || !open_encrypted(peer, c, a, packet, MSG_NOTIFICATION_REQ, plain, &plain_len, &nested) ||
                (counter = value_of(&nested, plain, AT_COUNTER, NULL)) == NULL ||
                (uint16_t)(((uint16_t)counter[2] << 8) | counter[3]) != c->counter) {
                urdos_wipe(plain, sizeof(plain));
                return client_error(c, packet[1], out, max, out_len);
            }
            urdos_wipe(plain, sizeof(plain));
        }
    }
    begin_response(&w, packet[1], c->method, SUB_NOTIFICATION);
    if ((code & NOTIFY_P) == 0u) {
        if ((c->flags & FLAG_REAUTHED) != 0u && !put_encrypted_counter(peer, c, &w, c->counter, false)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        *out_len = close_with_mac(c, &w, NULL, 0u);
    } else {
        *out_len = finish(&w);
    }
    if (*out_len == 0u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    c->flags |= FLAG_NOTIFIED;
    /* "the peer MUST respond ... even if the peer did not recognize the notification code"; one that implies failure ends it (6.3.4). */
    if ((code & NOTIFY_S) == 0u) {
        c->state = STATE_FAILING;
    } else if (code == NOTIFY_SUCCESS) {
        c->state = STATE_SUCCESS_NOTED;
    }
    return URDOS_SW_OK;
}

/* EAP-Request/AKA-Reauthentication (clauses 5.4, 5.5 and 9.7): the response (9.8). */
static uint16_t reauthentication(const urdos_eap_peer *peer, urdos_eap_conversation *c, const uint8_t *packet, size_t len, const attributes *a,
                                 uint8_t *out, size_t max, size_t *out_len, bool *answered)
{
    uint8_t plain[PLAINTEXT_MAX];
    size_t plain_len = 0;
    attributes nested;
    const uint8_t *counter_at;
    const uint8_t *nonce_at;
    uint16_t counter;
    bool too_small;
    writer w = { out, max, 0u, false };
    urdos_eap_kept kept;
    uint16_t sw;

    *answered = false;
    /* Only after this peer sent its fast re-authentication identity, and before a successful round (6.3.1: unexpected). */
    if ((c->flags & FLAG_REAUTH) == 0u || c->state == STATE_AUTHENTICATED || c->state == STATE_SUCCESS_NOTED ||
        !table_holds(peer, a, MSG_REAUTH_REQ, false)) {
        return client_error(c, packet[1], out, max, out_len);
    }
    /* "the recipient MUST process the AT_MAC attribute before looking at any other attributes" (10.15). */
    if (!mac_holds(c, a, packet, len, NULL, 0u) || !checkcode_holds(c, a, packet) ||
        !open_encrypted(peer, c, a, packet, MSG_REAUTH_REQ, plain, &plain_len, &nested)) {
        urdos_wipe(plain, sizeof(plain));
        return client_error(c, packet[1], out, max, out_len);
    }
    counter_at = value_of(&nested, plain, AT_COUNTER, NULL);
    nonce_at = value_of(&nested, plain, AT_NONCE_S, NULL);
    counter = (uint16_t)(((uint16_t)counter_at[2] << 8) | counter_at[3]);
    memcpy(c->session, &nonce_at[RAND_AT], 16u);
    /* "The peer MUST verify that its counter value is less than or equal to the value sent by the EAP server" (5.1). */
    too_small = counter < c->keys.counter;
    if (has(a, AT_RESULT_IND) && !too_small) {
        c->flags |= FLAG_RESULT_IND;
    }
    begin_response(&w, packet[1], c->method, SUB_REAUTHENTICATION);
    if (!put_encrypted_counter(peer, c, &w, counter, too_small) || (has(a, AT_CHECKCODE) && !put_checkcode(c, &w))) {
        urdos_wipe(plain, sizeof(plain));
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if ((c->flags & FLAG_RESULT_IND) != 0u && !too_small) {
        put_head(&w, AT_RESULT_IND, 0u, 0u);
    }
    /* "the MAC code is calculated over the following data: EAP packet| NONCE_S" (9.8). */
    *out_len = close_with_mac(c, &w, c->session, 16u);
    if (*out_len == 0u) {
        urdos_wipe(plain, sizeof(plain));
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (too_small) {
        /* "the peer MUST ignore the contents of the server's AT_NEXT_REAUTH_ID"; a full authentication follows (5.5). */
        urdos_wipe(plain, sizeof(plain));
        return URDOS_SW_OK;
    }
    c->counter = counter;
    c->state = STATE_AUTHENTICATED;
    c->flags |= FLAG_REAUTHED;
    /* The next one: the same keys, a counter above this one; none when the server gives no next identity (5.3) or the counter is at its end. */
    memset(&kept, 0, sizeof(kept));
    c->keys.counter = (uint16_t)(counter + 1u);
    kept.state = &c->keys;
    if (counter != 0xFFFFu) {
        const uint8_t *r = value_of(&nested, plain, AT_NEXT_REAUTH_ID, NULL);

        if (r != NULL) {
            kept.reauth_id = &r[4];
            kept.reauth_id_len = ((size_t)r[2] << 8) | r[3];
        }
    }
    sw = (peer->keep != NULL) ? peer->keep(peer->ctx, &kept) : URDOS_SW_OK;
    urdos_wipe(plain, sizeof(plain));
    *answered = sw == URDOS_SW_OK;
    return sw;
}

/* A Request of the method (RFC 4187 clause 8.1). */
static uint16_t method_request(const urdos_eap_peer *peer, urdos_eap_conversation *c, const uint8_t *packet, size_t len, uint8_t *out, size_t max,
                               size_t *out_len)
{
    attributes a;
    bool answered = false;
    uint16_t sw;

    c->method = peer->method;
    if (len < AKA_HEADER) {
        sw = client_error(c, packet[1], out, max, out_len);
    } else {
        parse(peer, &packet[AKA_HEADER], len - AKA_HEADER, AKA_HEADER, &a);
        if (a.bad) {
            sw = client_error(c, packet[1], out, max, out_len);
        } else {
            switch (packet[5]) {
            case SUB_IDENTITY:
                sw = table_holds(peer, &a, MSG_IDENTITY_REQ, false) ? identity_request(peer, c, packet, len, &a, out, max, out_len)
                                                                    : client_error(c, packet[1], out, max, out_len);
                break;
            case SUB_CHALLENGE:
                sw = challenge(peer, c, packet, len, &a, out, max, out_len, &answered);
                break;
            case SUB_NOTIFICATION:
                sw = notification(peer, c, packet, len, &a, out, max, out_len);
                break;
            case SUB_REAUTHENTICATION:
                sw = reauthentication(peer, c, packet, len, &a, out, max, out_len, &answered);
                break;
            default:
                /* "Unrecognized or unexpected EAP-AKA Subtype in the EAP request" (6.3.1). */
                sw = client_error(c, packet[1], out, max, out_len);
                break;
            }
        }
    }
    if (sw != URDOS_SW_OK || *out_len == 0u) {
        return sw;
    }
    c->flags |= FLAG_METHOD_ANSWERED;
    if ((c->flags & FLAG_STARTED) == 0u && peer->progress != NULL) {
        c->flags |= FLAG_STARTED;
        sw = peer->progress(peer->ctx, URDOS_EAP_STARTED);
    }
    if (sw == URDOS_SW_OK && answered && peer->progress != NULL) {
        sw = peer->progress(peer->ctx, URDOS_EAP_ANSWERED);
    }
    return sw;
}

void urdos_eap_conversation_end(urdos_eap_conversation *c)
{
    urdos_wipe(c, sizeof(*c));
}

/* EAP-Request/Identity (RFC 3748 clause 5.1; RFC 4187 clause 4.1.3): a new conversation, the identity the peer picks. */
static uint16_t eap_identity(const urdos_eap_peer *peer, urdos_eap_conversation *c, uint8_t identifier, uint8_t *out, size_t max, size_t *out_len)
{
    writer w = { out, max, 0u, false };
    bool found;

    urdos_eap_conversation_end(c);
    c->method = peer->method;
    /* The fast re-authentication identity if this peer keeps the state, else a pseudonym, else the permanent identity. */
    found = identity_of_kind(peer, c, URDOS_EAP_ID_REAUTH) || identity_of_kind(peer, c, URDOS_EAP_ID_PSEUDONYM) ||
            identity_of_kind(peer, c, URDOS_EAP_ID_PERMANENT);
    put_byte(&w, EAP_RESPONSE);
    put_byte(&w, identifier);
    put(&w, NULL, 2u);
    put_byte(&w, EAP_TYPE_IDENTITY);
    /* "If the Identity is unknown, the Identity Response field should be zero bytes in length". */
    if (found) {
        put(&w, c->identity, c->identity_len);
    }
    *out_len = finish(&w);
    if (*out_len == 0u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    return found ? identity_sent(peer, c) : URDOS_SW_OK;
}

uint16_t urdos_eap_take(const urdos_eap_peer *peer, urdos_eap_conversation *c, const uint8_t *packet, size_t len, uint8_t *out, size_t max,
                        size_t *out_len, urdos_eap_end *end, uint8_t keys[2u * URDOS_EAP_MSK_LEN])
{
    size_t eap_len;
    writer w = { out, max, 0u, false };

    *out_len = 0;
    *end = URDOS_EAP_GOES_ON;
    /* RFC 3748 clause 4: "A message with the Length field set to a value larger than the number of received octets MUST be silently discarded". */
    if (len < EAP_HEADER) {
        return URDOS_SW_WARN_NO_INFO;
    }
    eap_len = ((size_t)packet[2] << 8) | packet[3];
    if (eap_len < EAP_HEADER || eap_len > len) {
        return URDOS_SW_WARN_NO_INFO;
    }
    len = eap_len;
    switch (packet[0]) {
    case EAP_REQUEST:
        if (len < EAP_HEADER + 1u) {
            return URDOS_SW_WARN_NO_INFO;
        }
        switch (packet[4]) {
        case EAP_TYPE_IDENTITY:
            return eap_identity(peer, c, packet[1], out, max, out_len);
        case EAP_TYPE_NOTIFICATION:
            /* "The peer MUST respond to a Notification Request with a Notification Response" of no Type-Data (clause 5.2); EAP-AKA does not prohibit it (RFC 4187 clause 6.1). */
            put_byte(&w, EAP_RESPONSE);
            put_byte(&w, packet[1]);
            put(&w, NULL, 2u);
            put_byte(&w, EAP_TYPE_NOTIFICATION);
            *out_len = finish(&w);
            return (*out_len != 0u) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
        case EAP_TYPE_NAK:
            /* "Nak (Type 3) or Expanded Nak (Type 254) are valid only for Response packets" (clause 5): not a valid Request. */
            return URDOS_SW_WARN_NO_INFO;
        default:
            break;
        }
        if (packet[4] == peer->method) {
            return method_request(peer, c, packet, len, out, max, out_len);
        }
        /*
         * Another authentication Type, an Expanded Type among them (254, which this peer does not take): "a Nak Response
         * (Type 3) MUST be sent" with "the desired authentication Type(s)", here the one method of this client (clause
         * 5.3.1); but "A peer MUST NOT send a Nak ... after an initial non-Nak Response has been sent" (clause 4.1).
         */
        if ((c->flags & FLAG_METHOD_ANSWERED) != 0u) {
            return URDOS_SW_WARN_NO_INFO;
        }
        put_byte(&w, EAP_RESPONSE);
        put_byte(&w, packet[1]);
        put(&w, NULL, 2u);
        put_byte(&w, EAP_TYPE_NAK);
        put_byte(&w, peer->method);
        *out_len = finish(&w);
        return (*out_len != 0u) ? URDOS_SW_OK : URDOS_SW_TECHNICAL_PROBLEM;
    case EAP_RESPONSE:
        /*
         * "EAP packets with code equal to 2 "Response" for EAP type 1 "Identity"" (TS 102 310 v9.1 clause 6.1.1): the identity
         * the terminal answered with, which a new conversation uses (RFC 4187 clause 7: "the identity from the
         * EAP-Response/Identity packet"). No other Response is an input of the command.
         */
        if (len < EAP_HEADER + 1u || packet[4] != EAP_TYPE_IDENTITY || len - 5u > URDOS_EAP_IDENTITY_MAX) {
            return URDOS_SW_WARN_NO_INFO;
        }
        urdos_eap_conversation_end(c);
        c->method = peer->method;
        memcpy(c->identity, &packet[5], len - 5u);
        c->identity_len = (uint8_t)(len - 5u);
        c->identity_kind = URDOS_EAP_ID_PERMANENT;
        c->flags |= FLAG_IDENTITY;
        return URDOS_SW_OK;
    case EAP_SUCCESS:
        /*
         * "Success and Failure packets MUST NOT contain additional data" (RFC 3748 clause 4.2). RFC 4187 clause 6.3.4:
         * "silently discard any EAP-Success packets if they are received before the peer has successfully authenticated the
         * server and sent the EAP-Response/AKA-Challenge packet" (or -Reauthentication); with AT_RESULT_IND, only after the
         * notification "Success"; never after a notification of failure.
         */
        if (len != EAP_HEADER ||
            !((c->state == STATE_AUTHENTICATED && (c->flags & FLAG_RESULT_IND) == 0u) || c->state == STATE_SUCCESS_NOTED)) {
            return URDOS_SW_WARN_NO_INFO;
        }
        if (!end_keys(c, keys)) {
            urdos_wipe(keys, 2u * URDOS_EAP_MSK_LEN);
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        *end = URDOS_EAP_SUCCEEDED;
        return URDOS_SW_OK;
    case EAP_FAILURE:
        /*
         * "after success result indications have been exchanged by both sides, a Failure packet MUST be silently discarded"
         * (RFC 3748 clause 4.2). Elsewhere it is taken, an authorization outside the method being one that "may result in a
         * failed exchange" (RFC 4187 clause 6.3.3; its "SHOULD silently discard" for the other cases is not followed).
         */
        if (len != EAP_HEADER || c->state == STATE_SUCCESS_NOTED) {
            return URDOS_SW_WARN_NO_INFO;
        }
        *end = URDOS_EAP_FAILED;
        return URDOS_SW_AUTHENTICATION_ERROR;
    default:
        /* "EAP packets with other codes MUST be silently discarded" (clause 4). */
        return URDOS_SW_WARN_NO_INFO;
    }
}
