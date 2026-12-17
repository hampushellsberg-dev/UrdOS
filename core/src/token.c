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
 * UrdOS: Delegated Management's tokens and receipts (core/src/token.h). The token is verified with dap.c's
 * verifier, so every scheme of Table C-1 the card takes for a DAP it takes for a token (AES, ECC, RSA); the
 * receipt is the AES scheme alone, which UICC Configuration v2.0 clause 3.1.4 (page 16) makes the one to support
 * ("For the Delegated Management Receipt generation and verification, the AES scheme shall be supported").
 */
#include <string.h>

#include "dap.h"
#include "token.h"
#include "urdos/crypto.h"
#include "urdos/der_out.h"
#include "urdos/mask.h"
#include "urdos/package.h"
#include "urdos/privilege.h"
#include "urdos/wipe.h"

/* GPCS v2.4 clause 11.1.6, Table 11-14: the length of the Confirmation Counter. */
#define COUNTER_LEN 2u
#define TAG_PROVIDER_ID_NUMBER 0x0042u
#define TAG_IMAGE_NUMBER 0x0045u
#define TAG_CONTROL_REFERENCE URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 22u) /* 'B6' */
#define TAG_TOKEN_ID_DER URDOS_DER_TAG(URDOS_DER_CONTEXT, 19u)                  /* '93' */
/*
 * The room the deny list takes in the verifier's Data Store when it is first written: a recorded maximum is never raised
 * (CIC v2.1 page 78), so the list is given room to grow, within a supplementary domain's 128 octets (CIC v2.1 clause
 * 3.3.4) beside its other objects.
 */
#define DENY_LIST_ROOM 64u

bool urdos_token_needed(const urdos_sd *requester, bool provider)
{
    if (urdos_privilege_held(requester->privileges, (uint32_t)URDOS_PRIV_DELEGATED_MANAGEMENT)) {
        return true;
    }
    return urdos_privilege_held(requester->privileges, (uint32_t)URDOS_PRIV_AUTHORIZED_MANAGEMENT) && !provider;
}

bool urdos_token_id_of(const uint8_t *params, size_t len, const uint8_t **id, size_t *id_len)
{
    size_t at = 0u;
    urdos_der_item item;

    while (params != NULL && urdos_der_in_next(params, len, &at, &item) == URDOS_DER_IN_ITEM) {
        size_t in = 0u;
        urdos_der_item member;

        if (item.tag != TAG_CONTROL_REFERENCE) {
            continue;
        }
        while (urdos_der_in_next(item.value, item.length, &in, &member) == URDOS_DER_IN_ITEM) {
            if (member.tag == TAG_TOKEN_ID_DER && member.length != 0u && member.length <= URDOS_TOKEN_ID_MAX) {
                *id = member.value;
                *id_len = member.length;
                return true;
            }
        }
    }
    return false;
}

/* Whether `id` is one of the '93' objects of a deny list's value. */
static bool denied(const uint8_t *list, size_t len, const uint8_t *id, size_t id_len)
{
    size_t at = 0u;
    urdos_der_item item;

    while (urdos_der_in_next(list, len, &at, &item) == URDOS_DER_IN_ITEM) {
        if (item.tag == TAG_TOKEN_ID_DER && item.length == id_len && memcmp(item.value, id, id_len) == 0) {
            return true;
        }
    }
    return false;
}

urdos_sw urdos_token_verify(const urdos_fs *fs, uint8_t requester, uint8_t p1, uint8_t p2, const uint8_t *data, size_t before, const uint8_t *token,
                            size_t token_len, const uint8_t *token_id, size_t token_id_len, size_t lfdbh_len)
{
    uint8_t msg[5u + URDOS_TOKEN_DATA_MAX];
    size_t head;
    uint8_t list[URDOS_SD_STORE_VALUE_MAX];
    size_t list_len = 0u;
    urdos_sd_record key;
    uint8_t verifier = 0u;
    urdos_gp_sig v;

    if (fs == NULL || (data == NULL && before != 0u) || before > URDOS_TOKEN_DATA_MAX || token == NULL || token_len == 0u) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* CIC v2.1 clause 5.8.3.5: "verified by the closest Security Domain having the Token Verification privilege up in the hierarchy". */
    if (!urdos_sd_closest_up(fs, requester, (uint32_t)URDOS_PRIV_TOKEN_VERIFICATION, &verifier)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* Clause 9.2.3: "If a match is found, the Content Management command shall be rejected." */
    if (token_id != NULL && urdos_sd_store_get(fs, verifier, URDOS_TAG_DENY_LIST, list, sizeof(list), &list_len) &&
        denied(list, list_len, token_id, token_id_len)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* C.1.1.1: "Token verification and the corresponding delegated management operation shall fail if the Token verification key is not present". */
    if (!urdos_sd_record_for_holder(fs, verifier, URDOS_KVN_TOKEN, URDOS_KID_MECHANISM, &key)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /*
     * Section C.4, Tables C-4 to C-10: P1, P2, "'Length of the following data fields' is the value of Lc of the INSTALL
     * command excluding the Token and its length. It is coded on 1 byte for a value up to 255 or 3 bytes for a value
     * greater than 255" (page 257; page 256: "coded on 3 bytes with values from '00 01 00' to '00 FF FF'", P1 and P2 of
     * the last command of a chain, which the whole command carries: core/src/sd_chain.c), then those fields.
     */
    msg[0] = p1;
    msg[1] = p2;
    if (before > 255u) {
        msg[2] = 0x00u;
        msg[3] = (uint8_t)(before >> 8);
        msg[4] = (uint8_t)before;
        head = 5u;
    } else {
        msg[2] = (uint8_t)before;
        head = 3u;
    }
    if (before != 0u) {
        memcpy(&msg[head], data, before);
    }
    v = urdos_gp_verify(&key, msg, head + before, lfdbh_len, token, token_len);
    urdos_wipe(&key, sizeof(key));
    if (v == URDOS_GP_SIG_NOT_CHECKED) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    return (v == URDOS_GP_SIG_OK) ? URDOS_SW_OK : URDOS_SW_SECURITY_NOT_SATISFIED;
}

/* The receipt key '71' '01' of the generator: an AES key (UICC Configuration v2.0 clause 3.1.4). */
static bool receipt_key(const urdos_fs *fs, uint8_t generator, urdos_sd_record *key)
{
    if (!urdos_sd_record_for_holder(fs, generator, URDOS_KVN_RECEIPT, URDOS_KID_MECHANISM, key)) {
        return false;
    }
    return key->count == 1u && key->c[0].type == URDOS_SD_AES_TYPE && (key->c[0].len == 16u || key->c[0].len == 24u || key->c[0].len == 32u) &&
           key->c[0].at <= key->values_len && key->c[0].len <= key->values_len - key->c[0].at;
}

/* The Confirmation Counter the generator holds (0 when it never generated one: "initialized to zero"). */
static uint16_t counter_of(const urdos_fs *fs, uint8_t generator)
{
    uint8_t v[COUNTER_LEN];
    size_t len = 0u;

    if (!urdos_sd_store_get(fs, generator, URDOS_TAG_CONFIRMATION_COUNTER, v, sizeof(v), &len) || len != COUNTER_LEN) {
        return 0u;
    }
    return (uint16_t)((v[0] << 8) | v[1]);
}

/* Security Domain Unique Data (clause 11.1.6): '42' then '45' of the generator's Data Store, "without delimiters". */
static size_t unique_data(const urdos_fs *fs, uint8_t generator, uint8_t *out, size_t room)
{
    size_t a = 0u;
    size_t b = 0u;

    if (!urdos_sd_store_get(fs, generator, TAG_PROVIDER_ID_NUMBER, out, room, &a)) {
        a = 0u;
    }
    if (!urdos_sd_store_get(fs, generator, TAG_IMAGE_NUMBER, &out[a], room - a, &b)) {
        b = 0u;
    }
    return a + b;
}

urdos_sw urdos_receipt_ready(const urdos_fs *fs, uint8_t requester, bool *any, uint8_t *generator)
{
    urdos_sd_record key;
    uint8_t sdud[2u * URDOS_SD_STORE_VALUE_MAX];
    bool usable;

    *any = false;
    *generator = 0u;
    if (fs == NULL || !urdos_sd_closest_up(fs, requester, (uint32_t)URDOS_PRIV_RECEIPT_GENERATION, generator)) {
        return URDOS_SW_OK;
    }
    *any = true;
    usable = receipt_key(fs, *generator, &key);
    urdos_wipe(&key, sizeof(key));
    /* Table 11-14: SD Unique Data "1-n", Mandatory; the counter not at its maximum (section C.5: "shall not be reset to zero"). */
    if (!usable || unique_data(fs, *generator, sdud, sizeof(sdud)) == 0u || counter_of(fs, *generator) == URDOS_CONFIRMATION_COUNTER_MAX) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    return URDOS_SW_OK;
}

urdos_sw urdos_receipt_confirm(urdos_fs *fs, bool any, uint8_t generator, const uint8_t *data, size_t len, const uint8_t *token_id,
                               size_t token_id_len, uint8_t *out, size_t room, size_t *out_len)
{
    uint8_t conf[URDOS_CONFIRMATION_MAX];
    uint8_t signed_[URDOS_CONFIRMATION_MAX + 320u];
    uint8_t mac[URDOS_GP_AES_SIGNATURE];
    urdos_sd_record key;
    urdos_sd_store store;
    uint8_t value[COUNTER_LEN];
    size_t c = 0u;
    size_t n;
    uint16_t counter;
    bool ok;

    *out_len = 0u;
    if (!any) {
        /* GPCS v2.4 clause 11.5.3.1 and CIC v2.1 clause 5.9.2.4: no receipt, "only contains a value of '00'". */
        if (room < 1u) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        out[0] = 0x00u;
        *out_len = 1u;
        return URDOS_SW_OK;
    }
    counter = counter_of(fs, generator);
    /* Table 11-14: '02', the counter, the SD Unique Data with its length, the token identifier when the token had one. */
    conf[c++] = COUNTER_LEN;
    conf[c++] = (uint8_t)(counter >> 8);
    conf[c++] = (uint8_t)counter;
    n = unique_data(fs, generator, &conf[c + 2u], URDOS_SD_STORE_VALUE_MAX * 2u);
    if (n < 0x80u) {
        conf[c] = (uint8_t)n;
        memmove(&conf[c + 1u], &conf[c + 2u], n);
        c += 1u + n;
    } else {
        conf[c] = 0x81u;
        conf[c + 1u] = (uint8_t)n;
        c += 2u + n;
    }
    if (token_id != NULL && token_id_len != 0u && token_id_len <= URDOS_TOKEN_ID_MAX) {
        conf[c++] = (uint8_t)token_id_len;
        memcpy(&conf[c], token_id, token_id_len);
        c += token_id_len;
    }
    if (c + len > sizeof(signed_) || 1u + sizeof(mac) + c > room) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    memcpy(signed_, conf, c);
    if (len != 0u) {
        memcpy(&signed_[c], data, len);
    }
    if (!receipt_key(fs, generator, &key)) {
        urdos_wipe(&key, sizeof(key));
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /* Section C.5: "an AES receipt key, an ICV of binary zeroes, and the signature method described in section B.2.2". */
    /* A424: the key is long-term, masked under the command's masks (urdos/mask.h). */
    ok = urdos_mask_aes_cmac(&key.values[key.c[0].at], key.c[0].len, signed_, c + len, mac, sizeof(mac));
    urdos_wipe(&key, sizeof(key));
    if (!ok) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* "incremented by one (1) following each receipt generation", in the command's transaction. */
    if (!urdos_sd_store_load(fs, generator, &store)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    value[0] = (uint8_t)((counter + 1u) >> 8);
    value[1] = (uint8_t)(counter + 1u);
    if (urdos_sd_store_put_own(&store, URDOS_TAG_CONFIRMATION_COUNTER, value, sizeof(value)) != URDOS_SD_STORE_OK) {
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    switch (urdos_sd_store_save(fs, &store)) {
    case URDOS_SD_STORE_OK:
        break;
    case URDOS_SD_STORE_FULL:
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    default:
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    /* Table 11-13: the receipt's length ('10'), the receipt, the Confirmation Data. */
    out[0] = (uint8_t)sizeof(mac);
    memcpy(&out[1], mac, sizeof(mac));
    memcpy(&out[1u + sizeof(mac)], conf, c);
    *out_len = 1u + sizeof(mac) + c;
    urdos_wipe(mac, sizeof(mac));
    return URDOS_SW_OK;
}

urdos_sw urdos_deny_list_update(urdos_sd_store *store, const urdos_sd *domain, uint16_t tag, const uint8_t *value, size_t len)
{
    uint8_t list[URDOS_SD_STORE_VALUE_MAX];
    uint8_t next[URDOS_SD_STORE_VALUE_MAX];
    size_t list_len = 0u;
    size_t next_len = 0u;
    size_t at = 0u;
    urdos_der_item item;
    urdos_der_in_status s;
    urdos_sd_store_result r;

    /* Clause 11.11.5: "An attempt to store/update the Token Identifier Deny List ... for a Security Domain that does not have the Token Verification privilege shall be rejected." */
    if (!urdos_privilege_held(domain->privileges, (uint32_t)URDOS_PRIV_TOKEN_VERIFICATION)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (!urdos_sd_store_value(store, URDOS_TAG_DENY_LIST, list, sizeof(list), &list_len)) {
        list_len = 0u;
    }
    if (tag == URDOS_TAG_DENY_LIST) {
        memcpy(next, list, list_len);
        next_len = list_len;
    }
    /* Tables 11-106 and 11-107: '93' objects alone. */
    while ((s = urdos_der_in_next(value, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        if (item.tag != TAG_TOKEN_ID_DER || item.length == 0u || item.length > URDOS_TOKEN_ID_MAX) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (tag == URDOS_TAG_DENY_LIST) {
            /* "If an 'A0' (add to list) TLV includes a Token Identifier that is already present ... no error is returned." */
            if (denied(next, next_len, item.value, item.length)) {
                continue;
            }
            if (next_len + item.whole_length > sizeof(next)) {
                return URDOS_SW_NOT_ENOUGH_MEMORY;
            }
            memcpy(&next[next_len], item.whole, item.whole_length);
            next_len += item.whole_length;
        } else if (!denied(list, list_len, item.value, item.length)) {
            /* "If an 'A1' ... includes a Token Identifier that is not present ..., the entire operation shall fail". */
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    if (s != URDOS_DER_IN_END) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (tag == URDOS_TAG_DENY_REMOVE) {
        /* What is left: every identifier of the list that the removal does not name. */
        size_t in = 0u;

        while (urdos_der_in_next(list, list_len, &in, &item) == URDOS_DER_IN_ITEM) {
            if (!denied(value, len, item.value, item.length)) {
                memcpy(&next[next_len], item.whole, item.whole_length);
                next_len += item.whole_length;
            }
        }
    }
    r = urdos_sd_store_put_room(store, URDOS_TAG_DENY_LIST, next, next_len, DENY_LIST_ROOM);
    if (r == URDOS_SD_STORE_OK) {
        return URDOS_SW_OK;
    }
    return (r == URDOS_SD_STORE_FULL || r == URDOS_SD_STORE_TOO_LONG) ? URDOS_SW_NOT_ENOUGH_MEMORY : URDOS_SW_INCORRECT_DATA;
}
