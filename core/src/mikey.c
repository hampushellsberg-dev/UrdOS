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
 * UrdOS: MIKEY for the MBMS key Generation and Validation Function (urdos/mikey.h). IETF RFC 3830 sections 4.1.2, 4.1.4,
 * 4.2.3, 4.2.4, 5.2, 6; RFC 4563 sections 4 and 5; 3GPP TS 33.246 v19.0.0 clauses 6.4 and 6.5.
 */
#include "urdos/mikey.h"

#include <string.h>

#include "urdos/crypto.h"
#include "urdos/crypto_sha1.h"
#include "urdos/wipe.h"

#define ROW3(name, value, taken) { value, taken, 0u },
#define ROW4(name, value, taken, len) { value, taken, len },
static const urdos_mikey_row DATA_TYPES[] = { URDOS_MIKEY_DATA_TYPES(ROW3) };
static const urdos_mikey_row PAYLOADS[] = { URDOS_MIKEY_PAYLOADS(ROW3) };
static const urdos_mikey_row PRFS[] = { URDOS_MIKEY_PRFS(ROW3) };
static const urdos_mikey_row MAP_TYPES[] = { URDOS_MIKEY_MAP_TYPES(ROW3) };
static const urdos_mikey_row ENCR_ALGS[] = { URDOS_MIKEY_ENCR_ALGS(ROW3) };
static const urdos_mikey_row MAC_ALGS[] = { URDOS_MIKEY_MAC_ALGS(ROW4) };
static const urdos_mikey_row TS_TYPES[] = { URDOS_MIKEY_TS_TYPES(ROW4) };
static const urdos_mikey_row ID_TYPES[] = { URDOS_MIKEY_ID_TYPES(ROW3) };
static const urdos_mikey_row KEY_TYPES[] = { URDOS_MIKEY_KEY_TYPES(ROW3) };
static const urdos_mikey_row KV_TYPES[] = { URDOS_MIKEY_KV_TYPES(ROW3) };
static const urdos_mikey_row EXT_TYPES[] = { URDOS_MIKEY_EXT_TYPES(ROW3) };
static const urdos_mikey_row KEY_ID_TYPES[] = { URDOS_MIKEY_KEY_ID_TYPES(ROW4) };
static const urdos_mikey_row ERRORS[] = { URDOS_MIKEY_ERRORS(ROW3) };
#undef ROW3
#undef ROW4

#define TABLE(t) { t, sizeof(t) / sizeof((t)[0]) }
static const struct {
    const urdos_mikey_row *rows;
    size_t count;
} TABLES[URDOS_MIKEY_TABLE_COUNT] = {
    TABLE(DATA_TYPES), TABLE(PAYLOADS), TABLE(PRFS),      TABLE(MAP_TYPES),    TABLE(ENCR_ALGS), TABLE(MAC_ALGS), TABLE(TS_TYPES),
    TABLE(ID_TYPES),   TABLE(KEY_TYPES), TABLE(KV_TYPES), TABLE(EXT_TYPES), TABLE(KEY_ID_TYPES), TABLE(ERRORS),
};
#undef TABLE

const urdos_mikey_row *urdos_mikey_rows(urdos_mikey_table table, size_t *count)
{
    if ((unsigned)table >= (unsigned)URDOS_MIKEY_TABLE_COUNT) {
        *count = 0u;
        return NULL;
    }
    *count = TABLES[table].count;
    return TABLES[table].rows;
}

const urdos_mikey_row *urdos_mikey_row_of(urdos_mikey_table table, uint8_t value)
{
    size_t count = 0u;
    const urdos_mikey_row *rows = urdos_mikey_rows(table, &count);
    size_t i;

    for (i = 0u; i < count; i++) {
        if (rows[i].value == value) {
            return &rows[i];
        }
    }
    return NULL;
}

static bool taken(urdos_mikey_table table, uint8_t value)
{
    const urdos_mikey_row *row = urdos_mikey_row_of(table, value);

    return row != NULL && row->taken;
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* ---- section 4.1.2, the default PRF ---- */

#define PRF_LABEL_MAX 64u
#define PRF_OUT_MAX 40u
#define BLOCK_BITS_IN 32u /* "256 bits": half the input block of SHA-1, in octets */

bool urdos_mikey_prf(const uint8_t *inkey, size_t inkey_len, const uint8_t *label, size_t label_len, uint8_t *out, size_t out_len)
{
    /* A_0 is the label, up to PRF_LABEL_MAX octets; A_i a SHA-1 output. */
    uint8_t a[PRF_LABEL_MAX];
    uint8_t h[URDOS_HASH_MAX];
    uint8_t acc[PRF_OUT_MAX + URDOS_SHA1_LEN];
    size_t m;
    size_t s_at;
    bool ok = true;

    if (inkey == NULL || inkey_len == 0u || inkey_len > URDOS_MIKEY_PSK_MAX || label_len == 0u || label_len > PRF_LABEL_MAX || out_len == 0u ||
        out_len > PRF_OUT_MAX) {
        return false;
    }
    /* "let m = outkey_len / 160, rounded up" */
    m = (out_len + URDOS_SHA1_LEN - 1u) / URDOS_SHA1_LEN;
    memset(acc, 0, sizeof(acc));
    /* "split the inkey into n blocks ... all s_i, except possibly s_n, are 256 bits each", and the P of each XORed in. */
    for (s_at = 0u; ok && s_at < inkey_len; s_at += BLOCK_BITS_IN) {
        size_t s_len = (inkey_len - s_at < BLOCK_BITS_IN) ? inkey_len - s_at : BLOCK_BITS_IN;
        size_t a_len = label_len;
        size_t i;
        size_t j;

        /* A_0 = label */
        memcpy(a, label, label_len);
        for (i = 0u; ok && i < m; i++) {
            urdos_hash_part chain[1] = { { a, a_len } };
            urdos_hash_part parts[2];

            /* A_i = HMAC(s, A_(i-1)) */
            ok = urdos_hmac_parts(URDOS_HASH_SHA1, &inkey[s_at], s_len, chain, 1u, h);
            memcpy(a, h, URDOS_SHA1_LEN);
            a_len = URDOS_SHA1_LEN;
            /* HMAC(s, A_i || label) */
            parts[0].data = a;
            parts[0].len = URDOS_SHA1_LEN;
            parts[1].data = label;
            parts[1].len = label_len;
            ok = ok && urdos_hmac_parts(URDOS_HASH_SHA1, &inkey[s_at], s_len, parts, 2u, h);
            for (j = 0u; j < URDOS_SHA1_LEN; j++) {
                acc[i * URDOS_SHA1_LEN + j] ^= h[j];
            }
        }
    }
    if (ok) {
        memcpy(out, acc, out_len);
    }
    urdos_wipe(a, sizeof(a));
    urdos_wipe(h, sizeof(h));
    urdos_wipe(acc, sizeof(acc));
    return ok;
}

/* ---- section 4.1.4, the keys of a message ---- */

static bool derive_one(const uint8_t *psk, size_t psk_len, uint32_t constant, uint32_t csb_id, const uint8_t *rand, size_t rand_len, uint8_t *out,
                       size_t out_len)
{
    uint8_t label[4u + 1u + 4u + URDOS_MIKEY_RAND_MAX];

    if (rand_len > URDOS_MIKEY_RAND_MAX) {
        return false;
    }
    /* "label : constant || 0xFF || csb_id || RAND" */
    put32(label, constant);
    label[4] = 0xFFu;
    put32(&label[5], csb_id);
    if (rand_len != 0u) {
        memcpy(&label[9], rand, rand_len);
    }
    return urdos_mikey_prf(psk, psk_len, label, 9u + rand_len, out, out_len);
}

bool urdos_mikey_keys_derive(const uint8_t *psk, size_t psk_len, uint32_t csb_id, const uint8_t *rand, size_t rand_len, urdos_mikey_keys *keys)
{
    bool ok = derive_one(psk, psk_len, URDOS_MIKEY_CONST_ENCR, csb_id, rand, rand_len, keys->encr, sizeof(keys->encr)) &&
              derive_one(psk, psk_len, URDOS_MIKEY_CONST_SALT, csb_id, rand, rand_len, keys->salt, sizeof(keys->salt)) &&
              derive_one(psk, psk_len, URDOS_MIKEY_CONST_AUTH, csb_id, rand, rand_len, keys->auth, sizeof(keys->auth));

    if (!ok) {
        urdos_mikey_keys_wipe(keys);
    }
    return ok;
}

void urdos_mikey_keys_wipe(urdos_mikey_keys *keys)
{
    urdos_wipe(keys, sizeof(*keys));
}

/* ---- section 5.3, parsing ---- */

/* The Common Header (section 6.1): 10 octets, then the CS ID map info, 9 octets per CS for SRTP-ID (section 6.1.1),
 * none for the empty map (RFC 4563 section 5; TS 33.246 v19.0.0 clause 6.4.5.2: "no CS ID map info"). */
#define HDR_LEN 10u
#define SRTP_ID_LEN 9u
#define ID_MAX 255u

/* The Key ID General Extension's data (RFC 4563 section 4): Key ID Type sub-payloads, the Key Domain ID first. */
static bool key_ids(const uint8_t *data, size_t len, urdos_mikey_message *msg)
{
    size_t at = 0u;
    unsigned n = 0u;

    while (at < len) {
        const urdos_mikey_row *row;
        uint8_t type;
        uint8_t l;

        if (len - at < 2u) {
            return false;
        }
        type = data[at];
        l = data[at + 1u];
        row = urdos_mikey_row_of(URDOS_MIKEY_TABLE_KEY_ID_TYPE, type);
        if (row == NULL || l != row->len || (size_t)l > len - at - 2u) {
            return false;
        }
        /* Figures 6.4a and 6.4b: Key Domain ID, MSK ID, and for an MTK message the MTK ID, in that order. */
        if ((n == 0u && type != URDOS_MIKEY_KEY_DOMAIN) || (n == 1u && type != URDOS_MIKEY_MSK_ID) || (n == 2u && type != URDOS_MIKEY_MTK_ID) || n > 2u) {
            return false;
        }
        if (type == URDOS_MIKEY_KEY_DOMAIN) {
            memcpy(msg->key_domain, &data[at + 2u], 3u);
        } else if (type == URDOS_MIKEY_MSK_ID) {
            msg->msk_id = get32(&data[at + 2u]);
        } else {
            msg->mtk_id = (uint16_t)(((unsigned)data[at + 2u] << 8) | data[at + 3u]);
        }
        n++;
        at += 2u + l;
    }
    if (n < 2u) {
        return false;
    }
    msg->key_ids = (uint8_t)(n - 1u);
    return true;
}

urdos_mikey_parse_result urdos_mikey_parse(const uint8_t *octets, size_t len, urdos_mikey_message *msg)
{
    size_t at;
    uint8_t next;
    bool unsupported = false;
    bool key_id_seen = false;
    bool t_seen = false;

    memset(msg, 0, sizeof(*msg));
    if (octets == NULL || len < HDR_LEN) {
        return URDOS_MIKEY_MALFORMED;
    }
    msg->octets = octets;
    msg->len = len;
    if (octets[0] != URDOS_MIKEY_VERSION) {
        return URDOS_MIKEY_MALFORMED;
    }
    msg->data_type = octets[1];
    next = octets[2];
    msg->v = (octets[3] & 0x80u) != 0u;
    msg->csb_id = get32(&octets[4]);
    msg->cs_count = octets[8];
    msg->map_type = octets[9];
    if (!taken(URDOS_MIKEY_TABLE_DATA_TYPE, msg->data_type) || msg->data_type != URDOS_MIKEY_PRE_SHARED ||
        !taken(URDOS_MIKEY_TABLE_MAP_TYPE, msg->map_type)) {
        return URDOS_MIKEY_MALFORMED;
    }
    if (!taken(URDOS_MIKEY_TABLE_PRF, (uint8_t)(octets[3] & 0x7Fu))) {
        unsupported = true;
    }
    at = HDR_LEN;
    if (msg->map_type == URDOS_MIKEY_SRTP_ID) {
        if ((size_t)msg->cs_count * SRTP_ID_LEN > len - at) {
            return URDOS_MIKEY_MALFORMED;
        }
        at += (size_t)msg->cs_count * SRTP_ID_LEN;
    } else if (msg->cs_count != 0u) {
        return URDOS_MIKEY_MALFORMED;
    }
    /* Payload by payload; every Next payload field names the one after it, KEMAC the last (section 6.2). */
    for (;;) {
        uint8_t kind = next;
        size_t l;

        if (at >= len) {
            return URDOS_MIKEY_MALFORMED;
        }
        next = octets[at];
        switch (kind) {
        case URDOS_MIKEY_GENERAL_EXT: {
            /* Section 6.15: Next payload, Type, Length (16 bits), Data. */
            if (len - at < 4u) {
                return URDOS_MIKEY_MALFORMED;
            }
            l = ((size_t)octets[at + 2u] << 8) | octets[at + 3u];
            if (l > len - at - 4u) {
                return URDOS_MIKEY_MALFORMED;
            }
            if (octets[at + 1u] == URDOS_MIKEY_KEY_ID) {
                if (key_id_seen || !key_ids(&octets[at + 4u], l, msg)) {
                    return URDOS_MIKEY_MALFORMED;
                }
                key_id_seen = true;
            }
            /* Another type: "treated as an opaque object" (TS 33.246 v19.0.0 clause 6.5.3), inside the MAC. */
            at += 4u + l;
            break;
        }
        case URDOS_MIKEY_T: {
            const urdos_mikey_row *row;

            if (t_seen || len - at < 2u) {
                return URDOS_MIKEY_MALFORMED;
            }
            row = urdos_mikey_row_of(URDOS_MIKEY_TABLE_TS_TYPE, octets[at + 1u]);
            if (row == NULL || (size_t)row->len > len - at - 2u) {
                return URDOS_MIKEY_MALFORMED;
            }
            if (!row->taken) {
                unsupported = true;
            } else {
                msg->ts = get32(&octets[at + 2u]);
            }
            t_seen = true;
            at += 2u + row->len;
            break;
        }
        case URDOS_MIKEY_RAND:
            /* Section 6.11: Next payload, RAND len, RAND. */
            if (msg->rand_len != 0u || len - at < 2u || octets[at + 1u] < URDOS_MIKEY_RAND_MIN || octets[at + 1u] > URDOS_MIKEY_RAND_MAX ||
                (size_t)octets[at + 1u] > len - at - 2u) {
                return URDOS_MIKEY_MALFORMED;
            }
            msg->rand = &octets[at + 2u];
            msg->rand_len = octets[at + 1u];
            at += 2u + msg->rand_len;
            break;
        case URDOS_MIKEY_ID:
            /* Section 6.7: Next payload, ID Type, ID len (16 bits), ID. The first is IDi, the second IDr (Figure 6.5). */
            if (msg->ids >= 2u || len - at < 4u || !taken(URDOS_MIKEY_TABLE_ID_TYPE, octets[at + 1u])) {
                return URDOS_MIKEY_MALFORMED;
            }
            l = ((size_t)octets[at + 2u] << 8) | octets[at + 3u];
            if (l == 0u || l > ID_MAX || l > len - at - 4u) {
                return URDOS_MIKEY_MALFORMED;
            }
            if (msg->ids == 0u) {
                msg->idi = &octets[at + 4u];
                msg->idi_len = (uint16_t)l;
            } else {
                msg->idr = &octets[at + 4u];
                msg->idr_len = (uint16_t)l;
            }
            msg->ids++;
            at += 4u + l;
            break;
        case URDOS_MIKEY_SP:
            /* Section 6.10: Next payload, Policy no, Prot type, Policy param length (16 bits), Policy param. Held by the ME. */
            if (len - at < 5u) {
                return URDOS_MIKEY_MALFORMED;
            }
            l = ((size_t)octets[at + 3u] << 8) | octets[at + 4u];
            if (l > len - at - 5u) {
                return URDOS_MIKEY_MALFORMED;
            }
            msg->sps++;
            at += 5u + l;
            break;
        case URDOS_MIKEY_KEMAC: {
            const urdos_mikey_row *mac;

            /* Section 6.2: Next payload, Encr alg, Encr data len (16 bits), Encr data, Mac alg, MAC; nothing after it. */
            if (next != URDOS_MIKEY_LAST || len - at < 4u) {
                return URDOS_MIKEY_MALFORMED;
            }
            msg->encr_alg = octets[at + 1u];
            l = ((size_t)octets[at + 2u] << 8) | octets[at + 3u];
            if (l > len - at - 4u || len - at - 4u - l < 1u || urdos_mikey_row_of(URDOS_MIKEY_TABLE_ENCR_ALG, msg->encr_alg) == NULL) {
                return URDOS_MIKEY_MALFORMED;
            }
            msg->encr = &octets[at + 4u];
            msg->encr_len = (uint16_t)l;
            msg->mac_alg = octets[at + 4u + l];
            mac = urdos_mikey_row_of(URDOS_MIKEY_TABLE_MAC_ALG, msg->mac_alg);
            msg->mac_at = at + 5u + l;
            if (mac == NULL || len - msg->mac_at != mac->len) {
                return URDOS_MIKEY_MALFORMED;
            }
            if (!key_id_seen || !t_seen) {
                return URDOS_MIKEY_MALFORMED;
            }
            if (!mac->taken || !taken(URDOS_MIKEY_TABLE_ENCR_ALG, msg->encr_alg) || unsupported) {
                return URDOS_MIKEY_UNSUPPORTED;
            }
            return URDOS_MIKEY_OK;
        }
        case URDOS_MIKEY_LAST:
        default:
            /* The end before KEMAC, or a payload Figures 6.5 and 6.7 do not have. */
            return URDOS_MIKEY_MALFORMED;
        }
    }
}

bool urdos_mikey_shape(const urdos_mikey_message *msg, urdos_mikey_shape_kind kind)
{
    if (kind == URDOS_MIKEY_SHAPE_MSK) {
        /* Figure 6.5: EXT with one Key Type ID (the MSK ID, Figure 6.4a), T, RAND, IDi, IDr, {SP}, KEMAC; "The #CS field
         * shall be set to one" with SRTP-ID for streaming, zero with the empty map and no SP for download (clause 6.4.5.1,
         * RFC 4563 section 5: "there MUST NOT be any Security Policy payload"). */
        return msg->key_ids == 1u && msg->rand_len != 0u && msg->ids == 2u &&
               ((msg->map_type == URDOS_MIKEY_SRTP_ID && msg->cs_count == 1u) || (msg->map_type == URDOS_MIKEY_EMPTY && msg->sps == 0u));
    }
    /* Figure 6.7: EXT with two (Figure 6.4b), T, KEMAC; "#CS field shall be set to zero", the empty map, no SP; no RAND
     * ("MIKEY-RAND is not included in MTK messages") and no ID. */
    return msg->key_ids == 2u && msg->rand_len == 0u && msg->ids == 0u && msg->sps == 0u && msg->map_type == URDOS_MIKEY_EMPTY &&
           msg->cs_count == 0u;
}

bool urdos_mikey_mac_ok(const urdos_mikey_message *msg, const urdos_mikey_keys *keys)
{
    uint8_t mac[URDOS_HASH_MAX];
    urdos_hash_part part = { msg->octets, msg->mac_at };
    bool ok;

    /* Section 5.2: "Calculate the MAC/signature over the entire MIKEY message, except the MAC/Signature field". */
    if (msg->mac_alg != URDOS_MIKEY_HMAC_SHA_1_160 || msg->len - msg->mac_at != URDOS_MIKEY_MAC_LEN) {
        return false;
    }
    ok = urdos_hmac_parts(URDOS_HASH_SHA1, keys->auth, sizeof(keys->auth), &part, 1u, mac) &&
         urdos_same_octets(mac, &msg->octets[msg->mac_at], URDOS_MIKEY_MAC_LEN);
    urdos_wipe(mac, sizeof(mac));
    return ok;
}

/* ---- section 6.13, Key data out of KEMAC ---- */

#define ENCR_MAX 255u

/* The value of a Valid From or Valid To (section 6.14): its length octet, then up to four octets, unsigned. */
static bool interval_value(const uint8_t *data, size_t len, size_t *at, uint32_t *value)
{
    uint8_t l;
    uint8_t i;

    if (*at >= len) {
        return false;
    }
    l = data[*at];
    if (l == 0u || l > 4u || (size_t)l > len - *at - 1u) {
        return false;
    }
    *value = 0u;
    for (i = 0u; i < l; i++) {
        *value = (*value << 8) | data[*at + 1u + i];
    }
    *at += 1u + l;
    return true;
}

static bool key_data_read(const uint8_t *plain, size_t len, urdos_mikey_key_data *out, uint8_t *count)
{
    size_t at = 0u;
    size_t l;

    *count = 0u;
    if (len == 0u) {
        return true;
    }
    /* Next payload, Type (4 bits) and KV (4 bits), Key data len (16 bits), Key data, the salt, the KV data. */
    if (len < 4u || plain[0] != URDOS_MIKEY_LAST) {
        return false;
    }
    out->type = (uint8_t)(plain[1] >> 4);
    out->kv = (uint8_t)(plain[1] & 0x0Fu);
    if (!taken(URDOS_MIKEY_TABLE_KEY_TYPE, out->type) || !taken(URDOS_MIKEY_TABLE_KV_TYPE, out->kv)) {
        return false;
    }
    l = ((size_t)plain[2] << 8) | plain[3];
    at = 4u;
    if (l > URDOS_MIKEY_KEY_MAX || l > len - at) {
        return false;
    }
    memcpy(out->key, &plain[at], l);
    out->key_len = (uint8_t)l;
    at += l;
    out->salt_len = 0u;
    if (out->type == URDOS_MIKEY_TGK_SALT || out->type == URDOS_MIKEY_TEK_SALT) {
        if (len - at < 2u) {
            return false;
        }
        l = ((size_t)plain[at] << 8) | plain[at + 1u];
        if (l != URDOS_MIKEY_SALT_LEN || l > len - at - 2u) {
            return false;
        }
        memcpy(out->salt, &plain[at + 2u], l);
        out->salt_len = (uint8_t)l;
        at += 2u + l;
    }
    if (out->kv == URDOS_MIKEY_KV_INTERVAL &&
        (!interval_value(plain, len, &at, &out->valid_from) || !interval_value(plain, len, &at, &out->valid_to))) {
        return false;
    }
    if (at != len) {
        return false;
    }
    *count = 1u;
    return true;
}

bool urdos_mikey_key_data_take(const urdos_mikey_message *msg, const urdos_mikey_keys *keys, urdos_mikey_key_data *out, uint8_t *count)
{
    uint8_t iv[16];
    uint8_t plain[ENCR_MAX];
    bool ok;
    size_t i;

    memset(out, 0, sizeof(*out));
    *count = 0u;
    if (msg->encr_alg != URDOS_MIKEY_AES_CM_128 || msg->encr_len > ENCR_MAX) {
        return false;
    }
    if (msg->encr_len == 0u) {
        return true;
    }
    /* Section 4.2.3: IV = (S XOR (0x0000 || CSB ID || T)) || 0x0000, T 64 bits: the COUNTER after four zero octets (6.6). */
    memset(iv, 0, sizeof(iv));
    put32(&iv[2], msg->csb_id);
    put32(&iv[10], msg->ts);
    for (i = 0u; i < URDOS_MIKEY_SALT_KEY_LEN; i++) {
        iv[i] ^= keys->salt[i];
    }
    ok = urdos_aes_ctr(keys->encr, sizeof(keys->encr), iv, msg->encr, msg->encr_len, plain) && key_data_read(plain, msg->encr_len, out, count);
    urdos_wipe(plain, sizeof(plain));
    urdos_wipe(iv, sizeof(iv));
    if (!ok) {
        urdos_wipe(out, sizeof(*out));
        *count = 0u;
    }
    return ok;
}

/* ---- TS 33.246 v19.0.0 clause 6.4.5.2, the verification message ---- */

bool urdos_mikey_verification(const urdos_mikey_message *msg, const urdos_mikey_keys *keys, uint8_t *out, size_t cap, size_t *out_len)
{
    uint8_t idi[ID_MAX];
    uint8_t idr[ID_MAX];
    uint8_t ts[4];
    uint8_t mac[URDOS_HASH_MAX];
    uint32_t csb_id = msg->csb_id;
    size_t idi_len = msg->idi_len;
    size_t idr_len = msg->idr_len;
    size_t need;
    size_t at = 0u;
    urdos_hash_part parts[4];
    bool ok;

    if (idi_len == 0u || idr_len == 0u || idi_len > ID_MAX || idr_len > ID_MAX) {
        return false;
    }
    /* Everything of the received message first: it may lie where the answer goes. */
    memcpy(idi, msg->idi, idi_len);
    memcpy(idr, msg->idr, idr_len);
    put32(ts, msg->ts);
    need = HDR_LEN + 2u + sizeof(ts) + 4u + idr_len + 2u + URDOS_MIKEY_MAC_LEN;
    if (need > cap) {
        return false;
    }
    /* HDR: version, PSK ver msg, next T, V 0 with PRF MIKEY-1, the CSB ID received, #CS 0, the empty map. */
    out[at++] = URDOS_MIKEY_VERSION;
    out[at++] = URDOS_MIKEY_PSK_VERIFY;
    out[at++] = URDOS_MIKEY_T;
    out[at++] = URDOS_MIKEY_MIKEY_1;
    put32(&out[at], csb_id);
    at += 4u;
    out[at++] = 0u;
    out[at++] = URDOS_MIKEY_EMPTY;
    /* T: "The Responder does not create a new timestamp, but uses the timestamp used by the Initiator" (section 5.2). */
    out[at++] = URDOS_MIKEY_ID;
    out[at++] = URDOS_MIKEY_COUNTER;
    memcpy(&out[at], ts, sizeof(ts));
    at += sizeof(ts);
    /* IDr: "IDr is the ID of the UE", type NAI. */
    out[at++] = URDOS_MIKEY_V;
    out[at++] = URDOS_MIKEY_NAI;
    out[at++] = (uint8_t)(idr_len >> 8);
    out[at++] = (uint8_t)idr_len;
    memcpy(&out[at], idr, idr_len);
    at += idr_len;
    /* V: Next payload (Last), Auth alg, Ver data. */
    out[at++] = URDOS_MIKEY_LAST;
    out[at++] = URDOS_MIKEY_HMAC_SHA_1_160;
    parts[0].data = out;
    parts[0].len = at;
    parts[1].data = idi;
    parts[1].len = idi_len;
    parts[2].data = idr;
    parts[2].len = idr_len;
    parts[3].data = ts;
    parts[3].len = sizeof(ts);
    ok = urdos_hmac_parts(URDOS_HASH_SHA1, keys->auth, sizeof(keys->auth), parts, 4u, mac);
    if (ok) {
        memcpy(&out[at], mac, URDOS_MIKEY_MAC_LEN);
        at += URDOS_MIKEY_MAC_LEN;
        *out_len = at;
    }
    urdos_wipe(mac, sizeof(mac));
    return ok;
}
