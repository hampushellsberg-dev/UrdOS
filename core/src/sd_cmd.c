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
 * UrdOS: PUT KEY and GET DATA of a security domain of the profile, written once against
 * urdos_sd_call and called by both transports: an SCP03 session on a logical channel, and a secured packet to the
 * domain's TAR (core/src/internal.h). The command comes plain and its response goes back plain; the transport protects
 * both. What a command writes goes into the transaction the caller has begun, and only after every check has passed:
 * the card commits a command's transaction whatever its status word, so a refusal must leave nothing written.
 *
 * PUT KEY: GlobalPlatform Card Specification v2.4 ("GPCS") clause 11.8 with the Common Implementation Configuration
 * v2.1 ("CIC") clause 5.11, the UICC Configuration v2.0 ("UICC-C") chapter 4 and clause 5.10, TS 102 226 v19 clause
 * 8.2.1.5. GET DATA: GPCS clause 11.3, CIC clause 5.5 (Table 5-1), UICC-C Table 5-1, TS 102 226 v19 clause 8.2.1.7.
 */
#include <string.h>

#include "urdos/elf_upgrade.h"
#include "internal.h"
#include "sd_chain.h"
#include "sd_key.h"
#include "sd_load.h"
#include "sd_metadata.h"
#include "sd_scp11.h"
#include "sd_status_check.h"
#include "urdos/bertlv.h"
#include "urdos/crypto.h"
#include "urdos/der_out.h"
#include "urdos/applet_rt.h"
#include "urdos/platform.h"
#include "casd.h"
#include "urdos/privilege.h"
#include "urdos/sd.h"
#include "urdos/tdea.h"
#include "urdos/wipe.h"

/* GPCS Tables 11-65 and 11-66: b8 of P1 "more PUT KEY commands", b8 of P2 "multiple keys", b7 to b1 the number. */
#define MULTIPLE_KEYS 0x80u
#define NUMBER_BITS 0x7Fu
/* CIC v2.1 clause 5.11.2.2: "this parameter shall have a value of '81'" while the domain has no key set. */
#define P2_FIRST_KEY_SET 0x81u
/* GPCS Table 11-68: a Key Type of 'FF' is the Extended Format of Table 11-69. */
#define KEY_TYPE_EXTENDED 0xFFu
/* '82' of TS 103 481 v16.6 Annex C.1, triple DES of a previous GPCS release. */
#define KEY_TYPE_HISTORICAL_TDEA 0x82u
/* GPCS Annex B.8: the first three octets of the AES encryption of sixteen octets '01'. */
#define KCV_LEN 3u
#define KCV_INPUT 0x01u
/* TS 102 226 v19 clause 8.2.1.5.1: the length of the MAC goes with the key with identifier '02' of an SCP80 key set or the DAP set. */
#define KEY_ID_KID 2u
/* GPCS Table 11-11: b8 set is a GlobalPlatform command, clear an ISO one. */
#define CLA_PROPRIETARY 0x80u
/* CIC v2.1 clause 5.5.2.1: "If the instruction byte is 'CB', a response of '6D00' shall be returned." */
#define INS_GET_DATA_ODD 0xCBu
/* The longest response a domain gives here: the 256 octets of GPCS clause 11.1.5. */
#define ANSWER_MAX URDOS_RESPONSE_MAX
#define MNO_SD 0u

/* ---- PUT KEY ---- */

/*
 * One key of the data field as it is read: its identifier, its components (the clear values once deciphered, in
 * `values`), its check value, and the attributes of the Extended Format (Table 11-69) when it came in it.
 */
typedef struct {
    uint8_t id;
    uint8_t count;
    uint8_t type[URDOS_SD_COMPONENTS_MAX];
    uint16_t len[URDOS_SD_COMPONENTS_MAX];
    uint16_t at[URDOS_SD_COMPONENTS_MAX];
    uint8_t mac_len;
    uint8_t kcv_len;
    uint8_t kcv[KCV_LEN];
    bool extended;
    bool access_given;
    /*
     * A triple DES key that came ciphered whole in blocks of 8 under a triple DES Key-DEK (TS 102 226 v12.0.0
     * clause 8.2.1.5, ECB; GPCS v2.4 Table 11-71), not padded to AES's 16 after its length (clause 8.2.1.5.1).
     */
    bool des_plain;
    urdos_sd_key_attributes attr;
} put_key_field;

/* The clear values of the command's keys (an RSA key of 2048 bits in CRT form is the longest). */
#define PUT_VALUES_MAX URDOS_SD_VALUES_MAX
typedef struct {
    put_key_field fields[URDOS_SD_KEYS];
    uint8_t count;
    uint16_t used;
    uint8_t values[PUT_VALUES_MAX];
} put_key_data;

/* The AES block length, and a length rounded up to it. */
static size_t blocks_of(size_t len)
{
    return (len + URDOS_AES_BLOCK - 1u) / URDOS_AES_BLOCK * URDOS_AES_BLOCK;
}

static bool aes_key_length(size_t len)
{
    return len == 16u || len == 24u || len == 32u;
}

/*
 * A length of the key data field (GPCS clause 11.8.2.3.1: "coded as defined for ASN.1 BER-TLV ... except that the
 * length 128 may also be coded on one byte as '80'"). 0: no length there.
 */
static size_t field_length(const uint8_t *data, size_t len, uint32_t *value)
{
    if (len >= 1u && data[0] == 0x80u) {
        *value = 0x80u;
        return 1u;
    }
    return urdos_bertlv_length_parse(data, len, value);
}

/*
 * Whether a component's value is secret, and so comes ciphered (clause 11.8.2.3.2: "For a public key component, the
 * key component value does not need to be encrypted ... For a secret or private key component, the key component value
 * must be encrypted"; Tables 11-73 to 11-77, "Data Content Encrypted").
 */
static bool secret_component(uint8_t type)
{
    return type == URDOS_SD_AES_TYPE || type == URDOS_SD_DES_TYPE || type == URDOS_KEY_TLS_PSK || type == URDOS_KEY_RSA_N_PRIVATE || type == URDOS_KEY_RSA_D || type == URDOS_KEY_RSA_P ||
           type == URDOS_KEY_RSA_Q || type == URDOS_KEY_RSA_PQ || type == URDOS_KEY_RSA_DP1 || type == URDOS_KEY_RSA_DQ1 ||
           type == URDOS_KEY_ECC_PRIVATE;
}

/* Every key of the command deciphered in place, its check value held (Table 11-78: '6982' "Invalid Key Check Value"). */
static urdos_sw decipher(const urdos_card *card, const urdos_sd_call *call, uint8_t dek, put_key_data *d)
{
    uint8_t f;
    uint8_t c;

    for (f = 0u; f < d->count; f++) {
        put_key_field *k = &d->fields[f];

        for (c = 0u; c < k->count; c++) {
            size_t ciphered = k->des_plain ? k->len[c] : blocks_of(k->len[c]);
            urdos_sw strength;

            if (!secret_component(k->type[c])) {
                continue;
            }
            /* The issuer's policy of a Key-DEK of same or higher strength, before anything is deciphered. */
            strength = urdos_sd_dek_strength(card, call, dek, k->type[c], k->len[c]);
            if (strength != URDOS_SW_OK) {
                return strength;
            }
            if (call->decrypt_sensitive == NULL || !call->decrypt_sensitive(call->ctx, dek, &d->values[k->at[c]], ciphered)) {
                return URDOS_SW_CONDITIONS_NOT_SATISFIED;
            }
            /* The padding "may have any value" (TS 102 226 v19 clause 8.2.1.5.1; GPCS "arbitrary bytes"): not looked at. */
            urdos_wipe(&d->values[k->at[c] + k->len[c]], ciphered - k->len[c]);
        }
        if (k->count == 1u && k->type[0] == URDOS_SD_AES_TYPE && !urdos_sd_aes_kcv_holds(&d->values[k->at[0]], k->len[0], k->kcv)) {
            return URDOS_SW_SECURITY_NOT_SATISFIED;
        }
        /*
         * The clear value a bundle SP 800-67 Rev. 2 clause 3.1 allows (single DES is no key the card holds, '6A80' as
         * a wrong length), then GPCS v2.4 clause B.8's check value: eight '00' enciphered, the three highest octets.
         */
        if (k->count == 1u && k->type[0] == URDOS_SD_DES_TYPE) {
            uint8_t mine[KCV_LEN];
            bool holds;

            if (!urdos_tdea_bundle_valid(&d->values[k->at[0]], k->len[0])) {
                return URDOS_SW_INCORRECT_DATA;
            }
            holds = urdos_tdea_kcv(&d->values[k->at[0]], k->len[0], mine) && urdos_same_octets(mine, k->kcv, KCV_LEN);
            urdos_wipe(mine, sizeof(mine));
            if (!holds) {
                return URDOS_SW_SECURITY_NOT_SATISFIED;
            }
        }
        /* GP Amendment B v1.2 Table 3-13, "the three (3) most significant bytes of the SHA-1 digest of the key value". */
        if (k->count == 1u && k->type[0] == URDOS_KEY_TLS_PSK && !urdos_sd_psk_kcv_holds(&d->values[k->at[0]], k->len[0], 0x10u, k->kcv)) {
            return URDOS_SW_SECURITY_NOT_SATISFIED;
        }
    }
    return URDOS_SW_OK;
}

/*
 * One key component (Tables 11-68 to 11-71): its type, the length of its Key Component Block, the block. An AES key of
 * an SCP80 key set or the DAP set takes the "key data value" of TS 102 226 v19 clause 8.2.1.5.1 (the key's length, the
 * ciphered key, for KID '02' the MAC length); a secret component otherwise Table 11-70 when the block is no multiple
 * of 16 (its clear length first), else Table 11-71 (clause 11.8.2.3.3 tells them apart); a public one the clear value.
 * The value (ciphered, padded to whole blocks) goes to d->values; deciphered later.
 */
static urdos_sw component_of(const uint8_t *data, size_t len, size_t *at, bool etsi, put_key_field *k, put_key_data *d)
{
    uint32_t block_len = 0u;
    size_t n;
    uint8_t type;
    size_t value_len;
    size_t from;
    uint8_t c = k->count;

    if (c == URDOS_SD_COMPONENTS_MAX || *at >= len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (data[*at] == KEY_TYPE_EXTENDED) {
        /* Table 11-69: 'FF xx' for every component of the key, or none. */
        if ((c > 0u && !k->extended) || len - *at < 2u) {
            return URDOS_SW_INCORRECT_DATA;
        }
        k->extended = true;
        type = data[*at + 1u];
        *at += 2u;
    } else {
        if (k->extended) {
            return URDOS_SW_INCORRECT_DATA;
        }
        type = data[*at];
        *at += 1u;
    }
    /*
     * TS 103 481 v16.6 Annex C.1 codes "new 3DES 2 keys" and "3 keys" as '82', triple DES in CBC
     * before GPCS v2.4 made it "Reserved for historical reasons" (Table 11-16); for a secured packet's
     * key set or the DAP set it is taken as DES ('80') and kept as that (register page UX-38).
     */
    if (etsi && type == KEY_TYPE_HISTORICAL_TDEA) {
        type = URDOS_SD_DES_TYPE;
    }
    /* Table 11-16 through urdos_gp_key_type_use: single DES, SM4, the curve parameters refused there (urdos/sd.h). */
    if (urdos_gp_key_type_use(type) != URDOS_KEY_TYPE_USED) {
        return URDOS_SW_INCORRECT_DATA;
    }
    n = field_length(&data[*at], len - *at, &block_len);
    if (n == 0u || block_len == 0u || block_len > len - *at - n) {
        return URDOS_SW_INCORRECT_DATA;
    }
    *at += n;
    from = *at;
    *at += block_len;
    if (etsi && type == URDOS_SD_AES_TYPE) {
        size_t mac = (k->id == KEY_ID_KID) ? 1u : 0u;

        value_len = data[from];
        if (!aes_key_length(value_len) || block_len != 1u + blocks_of(value_len) + mac) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (mac != 0u) {
            uint8_t mac_len = data[from + block_len - 1u];

            if (mac_len != 4u && mac_len != 8u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            k->mac_len = mac_len;
        }
        from += 1u;
    } else if (etsi && type == URDOS_SD_DES_TYPE) {
        /*
         * A triple DES key of an SCP80 key set or the DAP set, under an AES Key-DEK in the "key data value" of TS 102
         * 226 v12.0.0 clause 8.2.1.5.1 ("Length of the key in bytes ... 16 or 24 for triple DES", the ciphered key in 16
         * or 32, no MAC length: "shall be present if "ciphered key" contains an AES key"), or under a triple DES Key-DEK
         * ciphered whole in ECB (clause 8.2.1.5; GPCS v2.4 Table 11-71: a multiple of DES's 8 has no length before it).
         * The two do not collide: 16 and 24 octets against 17 and 33. The Key-DEK that deciphers decides which holds: an
         * AES one cannot take 24 octets, and a key deciphered under the wrong one fails its check value.
         */
        if (block_len == URDOS_TDEA_KEY2 || block_len == URDOS_TDEA_KEY3) {
            value_len = block_len;
            k->des_plain = true;
        } else {
            value_len = data[from];
            if ((value_len != URDOS_TDEA_KEY2 && value_len != URDOS_TDEA_KEY3) || block_len != 1u + blocks_of(value_len)) {
                return URDOS_SW_INCORRECT_DATA;
            }
            from += 1u;
        }
    } else if (secret_component(type) && (block_len % URDOS_AES_BLOCK != 0u || type == URDOS_KEY_TLS_PSK)) {
        /* A PSK TLS key always has "Length of PSK key (in bytes)" before its ciphered value (Amendment B v1.2 Table 3-13). */
        uint32_t clear = 0u;
        size_t m = urdos_bertlv_length_parse(&data[from], block_len, &clear);

        if (m == 0u || clear == 0u || block_len - m != blocks_of(clear)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        value_len = clear;
        from += m;
    } else {
        value_len = block_len;
    }
    /* CIC v2.1 clause 5.11.2.3.1: "If the actual length of the Key Component Value is not a valid length for the specified Key Type". */
    if (value_len > URDOS_SD_COMPONENT_MAX || blocks_of(value_len) > PUT_VALUES_MAX - d->used || (type == URDOS_SD_AES_TYPE && !aes_key_length(value_len)) ||
        (type == URDOS_SD_DES_TYPE && value_len != URDOS_TDEA_KEY2 && value_len != URDOS_TDEA_KEY3)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    {
        size_t carried = !secret_component(type) ? value_len : (k->des_plain ? value_len : blocks_of(value_len));

        memcpy(&d->values[d->used], &data[from], carried);
        d->used = (uint16_t)(d->used + carried);
    }
    k->type[c] = type;
    k->len[c] = (uint16_t)value_len;
    k->at[c] = (uint16_t)(d->used - (!secret_component(type) ? value_len : (k->des_plain ? value_len : blocks_of(value_len))));
    k->count = (uint8_t)(c + 1u);
    return URDOS_SW_OK;
}

/*
 * One key data field: its components while a key type follows (clause 11.8.2.3.1: "Standardized Key Types being coded
 * with values greater than '7F', the length field for the Key Check Value can be unambiguously detected"), the length
 * of the Key Check Value and the value, and in the Extended Format the Key Usage Qualifier (deprecated, kept) and the
 * Key Access Condition, each after its length. For AES the check value "shall be present" and is three octets (Annex
 * B.8); for RSA and ECC "the length of the Key Check Value shall be '00'" (clauses 11.8.2.3.5 and 11.8.2.3.6).
 */
static urdos_sw key_field(const uint8_t *data, size_t len, size_t *at, bool etsi, put_key_field *k, put_key_data *d)
{
    urdos_sw sw;
    uint8_t n;

    do {
        sw = component_of(data, len, at, etsi, k, d);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
    } while (*at < len && (data[*at] > 0x7Fu));
    if (*at >= len) {
        return URDOS_SW_INCORRECT_DATA;
    }
    k->kcv_len = data[*at];
    *at += 1u;
    /* GPCS v2.4 clause 11.8.2.3.3, "For all Key Types described in section B.8, the Key Check Value shall be present" (DES too). */
    if (k->count == 1u && (k->type[0] == URDOS_SD_AES_TYPE || k->type[0] == URDOS_SD_DES_TYPE || k->type[0] == URDOS_KEY_TLS_PSK)) {
        if (k->kcv_len != KCV_LEN || len - *at < KCV_LEN) {
            return URDOS_SW_INCORRECT_DATA;
        }
        memcpy(k->kcv, &data[*at], KCV_LEN);
        *at += KCV_LEN;
    } else if (k->kcv_len != 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!k->extended) {
        return URDOS_SW_OK;
    }
    /* Table 11-69: "Length of Key Usage Qualifier '00' - '7F' ... (DEPRECATED) 0-2", "Length of Key Access Condition ... 0-1". */
    if (*at >= len || data[*at] > 2u || len - *at - 1u < data[*at]) {
        return URDOS_SW_INCORRECT_DATA;
    }
    n = data[*at];
    k->attr.usage_len = n;
    memcpy(k->attr.usage, &data[*at + 1u], n);
    *at += 1u + n;
    if (*at >= len || data[*at] > 1u || len - *at - 1u < data[*at]) {
        return URDOS_SW_INCORRECT_DATA;
    }
    n = data[*at];
    if (n == 1u) {
        k->attr.access = data[*at + 1u];
        k->access_given = true;
    }
    *at += 1u + n;
    return URDOS_SW_OK;
}

/* Whether the domain holds a key set of any version: CIC v2.1 clause 5.11.2.2 asks for P2 '81' until it does. */
static bool has_key_set(const urdos_fs *fs, uint8_t domain)
{
    unsigned v;
    uint8_t version = 0u;
    uint8_t id = 0u;

    for (v = URDOS_SD_SCP80_FIRST; v <= URDOS_SD_SCP03_LAST; v++) {
        if (urdos_sd_keyset_version((uint8_t)v) && urdos_sd_keyset_present(fs, domain, (uint8_t)v)) {
            return true;
        }
    }
    /* A key record is a key the domain holds as well. */
    return urdos_sd_record_next(fs, domain, &version, &id);
}

/*
 * The key set whose Key-DEK deciphers the keys (TS 102 226 v19 clause 8.2.1.5.0, for an SCP80 key set as the target):
 * "When replacing or adding key(s) within the same key set, or when updating the key version number of a key set, the
 * encrypting key to be used is the DEK of the same key version number as the changed key(s)" (P1's version, or the
 * version of the set being added to); "When creating keys or key set(s) ... the DEK of the same key version number as
 * KIc and KID in the Command Packet". Any other target, and anything under SCP03, takes the transport's own key set:
 * "For creating or updating keys with a KVN greater than '0F', the DEK key of current SCP session shall be used"
 * (UICC-C v2.0 chapter 4, page 25).
 */
static uint8_t dek_version(const urdos_sd_call *call, uint8_t old, uint8_t target, bool adding_to_set)
{
    if (call->transport == URDOS_SD_BY_SCP80 && target <= URDOS_SD_SCP80_LAST) {
        if (old != 0u) {
            return old;
        }
        if (adding_to_set) {
            return target;
        }
    }
    return call->key_version;
}

/*
 * The key set the command makes (GPCS clause 11.8.2.3.3, CIC v2.1 clauses 3.2.5.4 and 5.11.2.1), in `set` before the new
 * keys go into it, from what the domain holds:
 * - P1 '00' and a version the domain has no set of: a new key set, counter zero;
 * - P1 '00' and a version it has: the keys added to it, each of an identifier the set does not hold ("the SE shall check
 *   that the new KVN/KID does not identify a key already present"), the counter kept (no key of it is updated);
 * - P1 a version it has: its keys replaced, each by one of the same type and length; the new version, when it is
 *   another, one the domain has no set of. A set moves to another version whole ("a complete Key Set shall be loaded,
 *   otherwise a response of '6985'", said of the Default Key Set and held here for every set, since the store keeps a
 *   set as one object). The Sequence Counter of an SCP03 set is reset (clause 5.11.2.1); the counter of an SCP80 set
 *   (TS 102 225 v19's replay counter, no Sequence Counter of the CIC) is kept while the version stays and zero at a new
 *   one.
 */
static urdos_sw merged(const urdos_fs *fs, uint8_t domain, uint8_t old, uint8_t target, const put_key_data *d, urdos_sd_keyset *set,
                       bool *creating)
{
    bool in_command[URDOS_SD_KEYS] = { false, false, false };
    size_t k;
    uint8_t i;

    *creating = false;
    for (k = 0u; k < d->count; k++) {
        in_command[d->fields[k].id - 1u] = true;
    }
    memset(set, 0, sizeof(*set));
    if (old != 0u) {
        if (!urdos_sd_keyset_read(fs, domain, old, set)) {
            return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        for (k = 0u; k < d->count; k++) {
            const urdos_sd_key *was = &set->keys[d->fields[k].id - 1u];

            if (was->type == 0u) {
                return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
            }
            if (was->type != d->fields[k].type[0] || was->len != d->fields[k].len[0]) {
                return URDOS_SW_INCORRECT_DATA;
            }
        }
        if (target != old) {
            if (urdos_sd_keyset_present(fs, domain, target)) {
                return URDOS_SW_INCORRECT_DATA;
            }
            for (i = 0u; i < URDOS_SD_KEYS; i++) {
                if (set->keys[i].type != 0u && !in_command[i]) {
                    return URDOS_SW_CONDITIONS_NOT_SATISFIED;
                }
            }
        }
        if (urdos_sd_scp03_version(target) || target != old) {
            memset(set->counter, 0, sizeof(set->counter));
        }
        if (target != old) {
            urdos_sd_keyset cleared;

            *creating = !urdos_sd_keyset_read(fs, domain, target, &cleared);
            urdos_wipe(&cleared, sizeof(cleared));
        }
    } else if (urdos_sd_keyset_present(fs, domain, target)) {
        if (!urdos_sd_keyset_read(fs, domain, target, set)) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
        for (k = 0u; k < d->count; k++) {
            if (set->keys[d->fields[k].id - 1u].type != 0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
        }
    } else {
        urdos_sd_keyset cleared;

        /* A set that was moved away leaves an object with no key: written over, it takes no room. */
        *creating = !urdos_sd_keyset_read(fs, domain, target, &cleared);
        urdos_wipe(&cleared, sizeof(cleared));
    }
    return URDOS_SW_OK;
}


/* The AES keys of a key set's version: merged into the set, written once, the old set cleared when it moved. */
static urdos_sw keep_in_set(urdos_card *card, const urdos_sd_call *call, const urdos_sd *sd, uint8_t old, uint8_t target, put_key_data *d)
{
    urdos_fs *fs = urdos_domain_fs(card, call->platform);
    urdos_sd_keyset set;
    bool creating = false;
    urdos_fs_error error;
    urdos_sw sw = URDOS_SW_OK;
    uint8_t k;

    for (k = 0u; sw == URDOS_SW_OK && k < d->count; k++) {
        const put_key_field *f = &d->fields[k];
        /* A triple DES key only where urdos_sd_des_key_allowed puts one; its bundle is held once deciphered. */
        bool des = f->count == 1u && f->type[0] == URDOS_SD_DES_TYPE && (f->len[0] == URDOS_TDEA_KEY2 || f->len[0] == URDOS_TDEA_KEY3) &&
                   ((target >= URDOS_SD_SCP80_FIRST && target <= URDOS_SD_SCP80_LAST) || (target == URDOS_SD_DAP_VERSION && f->id == 2u));

        if (f->count != 1u || (f->type[0] != URDOS_SD_AES_TYPE && !des) || f->id > URDOS_SD_KEYS) {
            sw = URDOS_SW_INCORRECT_DATA;
        } else if (d->fields[k].access_given) {
            sw = urdos_sd_key_attributes_check(sd, target, &d->fields[k].attr);
        }
    }
    if (sw == URDOS_SW_OK) {
        sw = merged(fs, call->domain, old, target, d, &set, &creating);
    }
    if (sw == URDOS_SW_OK) {
        bool adding_to_set = old == 0u && !creating && urdos_sd_keyset_present(fs, call->domain, target);

        sw = decipher(card, call, dek_version(call, old, target, adding_to_set), d);
    }
    for (k = 0u; sw == URDOS_SW_OK && k < d->count; k++) {
        const put_key_field *f = &d->fields[k];
        urdos_sd_key *key = &set.keys[f->id - 1u];
        urdos_sd_key_attributes attr = f->attr;

        /* A replaced key keeps what the command does not give again ("Other key attributes ... may be changed"). */
        if (old != 0u) {
            if (!f->access_given) {
                attr.access = key->attr.access;
                attr.access_given = key->attr.access_given;
            } else {
                attr.access_given = 1u;
            }
            if (attr.usage_len == 0u) {
                attr.usage_len = key->attr.usage_len;
                memcpy(attr.usage, key->attr.usage, sizeof(attr.usage));
            }
            attr.purpose_len = key->attr.purpose_len;
            memcpy(attr.purpose, key->attr.purpose, sizeof(attr.purpose));
            attr.details_len = key->attr.details_len;
            memcpy(attr.details, key->attr.details, sizeof(attr.details));
        } else if (!f->access_given) {
            attr.access = urdos_sd_key_default_access(target);
        } else {
            attr.access_given = 1u;
        }
        memset(key, 0, sizeof(*key));
        key->type = f->type[0];
        key->len = (uint8_t)f->len[0];
        key->mac_len = f->mac_len;
        memcpy(key->data, &d->values[f->at[0]], f->len[0]);
        key->attr = attr;
    }
    /* Table 11-78: '6A84' "Not enough memory space". */
    /* SCP03D-01: Amendment D v1.1.2 clause 6.2.2.1, the sequence counter zero for a set replaced whole. */
    if (sw == URDOS_SW_OK && urdos_sd_scp03_version(target) && old != 0u && d->count == URDOS_SD_KEYS) {
        memset(set.counter, 0, URDOS_SCP03_SEQUENCE);
    }
    if (sw == URDOS_SW_OK && creating && !urdos_sd_keyset_room(fs)) {
        sw = URDOS_SW_NOT_ENOUGH_MEMORY;
    }
    if (sw == URDOS_SW_OK) {
        error = urdos_sd_keyset_write(fs, call->domain, target, &set);
        if (error == URDOS_FS_ERR_FULL) {
            sw = URDOS_SW_NOT_ENOUGH_MEMORY;
        } else if (error != URDOS_FS_OK || (old != 0u && target != old && !urdos_sd_keyset_clear(fs, call->domain, old))) {
            /* Table 11-78: '6581' "Memory failure"; what was written goes with the transaction. */
            urdos_tx_doom(urdos_card_tx(card));
            sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    if (sw == URDOS_SW_OK && urdos_sd_keyset_complete(&set)) {
        sw = urdos_sd_default_follows(card, fs, call->domain, old, target);
    }
    urdos_wipe(&set, sizeof(set));
    return sw;
}

/*
 * The keys of a record's version (CIC v2.1 Table 4-2): each key its own record, AES or (one key alone, "P2.b8 shall be
 * set to 0", CIC v2.1 clauses 5.11.2.3.2 and 5.11.2.3.3, '6A86') RSA or ECC, checked by the library, then kept under
 * urdos_sd_record_keep's rules.
 */
static urdos_sw keep_in_records(urdos_card *card, const urdos_sd_call *call, const urdos_sd *sd, uint8_t old, uint8_t target, bool multiple,
                                put_key_data *d)
{
    urdos_fs *fs = urdos_domain_fs(card, call->platform);
    urdos_sd_record record;
    urdos_sw sw = URDOS_SW_OK;
    uint8_t k;
    uint8_t c;

    for (k = 0u; sw == URDOS_SW_OK && k < d->count; k++) {
        /* A PSK TLS key is one component too, and comes with its DEK (Amendment B v1.2 clause 3.3.2). */
        if (!(d->fields[k].count == 1u && (d->fields[k].type[0] == URDOS_SD_AES_TYPE || d->fields[k].type[0] == URDOS_KEY_TLS_PSK)) && multiple) {
            sw = URDOS_SW_INCORRECT_P1P2;
        }
    }
    if (sw == URDOS_SW_OK) {
        sw = decipher(card, call, call->key_version, d);
    }
    /* Every key checked before the first is kept: "the card must handle the multiple keys ... in an atomic manner". */
    for (k = 0u; sw == URDOS_SW_OK && k < d->count; k++) {
        const put_key_field *f = &d->fields[k];

        memset(&record, 0, sizeof(record));
        record.version = target;
        record.id = f->id;
        record.attr = f->attr;
        record.count = f->count;
        for (c = 0u; c < f->count; c++) {
            record.c[c].type = f->type[c];
            record.c[c].len = f->len[c];
            record.c[c].at = record.values_len;
            memcpy(&record.values[record.values_len], &d->values[f->at[c]], f->len[c]);
            record.values_len = (uint16_t)(record.values_len + f->len[c]);
        }
        sw = urdos_sd_key_check(&record);
        if (sw == URDOS_SW_OK && f->access_given) {
            sw = urdos_sd_key_attributes_check(sd, target, &record.attr);
        }
        if (sw == URDOS_SW_OK) {
            sw = urdos_sd_record_keep(card, fs, call->domain, &record, f->access_given, (old != 0u) ? URDOS_SD_KEEP_REPLACE : URDOS_SD_KEEP_ADD,
                                      old);
        }
        if (sw != URDOS_SW_OK && k > 0u) {
            urdos_tx_doom(urdos_card_tx(card));
        }
    }
    urdos_wipe(&record, sizeof(record));
    return sw;
}

/*
 * The data field of PUT KEY whole (one command, or a chain put together): the new version, the key data fields, the
 * keys kept, the response of clause 11.8.3.1.
 */
static urdos_sw put_key_whole(urdos_card *card, const urdos_sd_call *call, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len,
                              urdos_response *resp)
{
    put_key_data d;
    urdos_sd sd;
    size_t at = 1u;
    size_t room = (call->response_room < ANSWER_MAX) ? call->response_room : ANSWER_MAX;
    uint8_t old = (uint8_t)(p1 & NUMBER_BITS);
    uint8_t first = (uint8_t)(p2 & NUMBER_BITS);
    uint8_t target;
    bool multiple = (p2 & MULTIPLE_KEYS) != 0u;
    bool records;
    bool etsi;
    urdos_sw sw = URDOS_SW_OK;
    size_t k;
    size_t kcvs = 0u;
    urdos_fs *fs = urdos_domain_fs(card, call->platform);

    if (fs == NULL || !urdos_sd_read(fs, call->domain, &sd)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* The version the data field names, read only to tell key sets from records before the field itself is checked. */
    records = data != NULL && len >= 1u && urdos_sd_record_version(data[0]);
    /* CIC v2.1 clause 5.11.2.2: key identifier 0 '6A86'; Table 4-1 has '01' to '03' for both protocols, Table 4-2 '01' and up. */
    if (first == 0u || (!records && first > URDOS_SD_KEYS)) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (!has_key_set(fs, call->domain) && p2 != P2_FIRST_KEY_SET && !records) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    /* CIC v2.1 clause 5.11.2.1: "If the corresponding Key Set is not present in the Security Domain, ... '6A88'". */
    if (old != 0u && !(urdos_sd_keyset_present(fs, call->domain, old) || urdos_sd_record_any(fs, call->domain, old))) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    if (len < 1u || data == NULL) {
        return URDOS_SW_INCORRECT_DATA;
    }
    target = data[0];
    /*
     * The new version: one of CIC v2.1 Table 4-1 this card keeps key sets for, SCP80 '01' to '0F', the DAP
     * set '11' or SCP03 '30' to '3F', or of Table 4-2 for the key records ('70' to '7F' without '74'); of
     * the same kind as the one it replaces. The table's other rows are protocols the card does not have.
     */
    if (!(urdos_sd_keyset_version(target) || records) ||
        (old != 0u && (urdos_sd_record_version(old) != records || (!records && urdos_sd_scp03_version(old) != urdos_sd_scp03_version(target))))) {
        return URDOS_SW_INCORRECT_DATA;
    }
    etsi = target <= URDOS_SD_SCP80_LAST || target == URDOS_SD_DAP_VERSION;
    memset(&d, 0, sizeof(d));
    while (at < len) {
        if (d.count == URDOS_SD_KEYS || (!records && first + d.count > URDOS_SD_KEYS) || (!multiple && d.count == 1u)) {
            sw = URDOS_SW_INCORRECT_DATA;
            break;
        }
        d.fields[d.count].id = (uint8_t)(first + d.count);
        sw = key_field(data, len, &at, etsi, &d.fields[d.count], &d);
        if (sw != URDOS_SW_OK) {
            break;
        }
        if (d.fields[d.count].kcv_len == KCV_LEN) {
            kcvs++;
        }
        d.count++;
    }
    /* P2 b8 says "Multiple keys" (Table 11-66): one key alone under it is no such data field. */
    if (sw == URDOS_SW_OK && (d.count == 0u || (multiple && d.count < 2u))) {
        sw = URDOS_SW_INCORRECT_DATA;
    }
    if (sw == URDOS_SW_OK && 1u + KCV_LEN * kcvs > room) {
        sw = URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    if (sw == URDOS_SW_OK) {
        sw = records ? keep_in_records(card, call, &sd, old, target, multiple, &d) : keep_in_set(card, call, &sd, old, target, &d);
    }
    if (sw == URDOS_SW_OK) {
        size_t n = 1u;

        /* Clause 11.8.3.1: "the Key Version Number followed by the Key Check Value(s) not preceded by a length, if any". */
        resp->buf[0] = target;
        for (k = 0u; k < d.count; k++) {
            if (d.fields[k].kcv_len == KCV_LEN) {
                memcpy(&resp->buf[n], d.fields[k].kcv, KCV_LEN);
                n += KCV_LEN;
            }
        }
        resp->len = (uint16_t)n;
    }
    urdos_wipe(&d, sizeof(d));
    return sw;
}

/*
 * PUT KEY (GPCS clause 11.8, CIC v2.1 clause 5.11). The order of the refusals: the class ('6E00') and the session
 * ('6982'); a chain's header ('6985'); what P1 and P2 say ('6A86'); the key set P1 names ('6A88'); the data field
 * ('6A80'); what the domain holds against it ('6A88', '6A80', '6985'); the keys deciphered and their check values
 * ('6982'); the room ('6A84'); then the one write.
 *
 * A108: GlobalPlatform command chaining (clause 11.1.5.1, page 163): P1 b8 "More PUT KEY commands"; the
 * commands "shall directly follow each other and have the same command header, except for Lc and the chaining
 * information in P1. If this is not the case, a '6985' error status shall be returned and the chaining session
 * shall be aborted"; "The data fields of the sequence of commands shall be concatenated on the card"; '9000'
 * with no data for each but the last, which gives the response. "If chaining is not supported or if the
 * chaining limit has been reached, then a '6A86'": a chain longer than the card's buffer (urdos/sd_perso.h).
 */
urdos_sw urdos_sd_put_key(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    urdos_command whole;
    urdos_sd sd;
    urdos_sw sw;

    resp->len = 0u;
    if (urdos_domain_fs(card, call->platform) == NULL || !urdos_sd_read(urdos_domain_fs(card, call->platform), call->domain, &sd)) {
        urdos_sd_chain_done(card);
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    /* Table 11-64: CLA '80' to '8F', 'C0' to 'CF' or 'E0' to 'EF'; Table 11-10 '6E00' "Invalid class". */
    if ((cmd->cla & CLA_PROPRIETARY) == 0u) {
        urdos_sd_chain_done(card);
        return URDOS_SW_CLA_NOT_SUPPORTED;
    }
    /*
     * CIC v2.1 clause 5.11.1: "may only be issued within a Secure Channel Session"; this card's choice: with C-MAC, and
     * AUTHENTICATED (GPCS v2.4 Table 11-2), which an SCP11b session is not (GP Amendment F v1.2 4.7).
     */
    if ((call->level & URDOS_SCP03_C_MAC) == 0u || (call->level & URDOS_SCP03_AUTHENTICATED) == 0u) {
        urdos_sd_chain_done(card);
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* The chain is the three commands' (core/src/sd_chain.c). */
    if (urdos_sd_chain_take(card, call, cmd, &whole, &sw)) {
        return sw;
    }
    sw = put_key_whole(card, call, whole.p1, whole.p2, whole.data, whole.data_len, resp);
    urdos_sd_chain_done(card);
    /* The automatic move to PERSONALIZED once the keys are complete ('84' not given at its INSTALL). */
    if (sw == URDOS_SW_OK) {
        sw = urdos_sd_auto_personalize(card, call->platform, call->domain);
        if (sw != URDOS_SW_OK) {
            resp->len = 0u;
        }
    }
    return sw;
}

/* ---- GET DATA ---- */

/*
 * The objects a domain answers and those it does not (CIC v2.1 Table 5-1 whole, 11 rows, with UICC-C v2.0 Table 5-1, 5
 * rows, and what GPCS v2.4 clause 11.3.2.1 adds: 'E1', 'D5', 'D3', '2F00', 'A0'). P1 and P2 as one number.
 */
/* '6A88' until the domain's personalisation stored them (CIC clause 5.5.2: "before the data has been explicitly populated") */
#define DO_IIN 0x0042u
#define DO_CIN 0x0045u
#define DO_SD_MANAGER_URL 0x5F50u /* "shall be available if previously stored" */
/* Not a tag: the answer came out of the Data Store. */
#define DO_STORED 0x10000u
#define DO_DIVERSIFICATION 0x00CFu
#define DO_KEY_INFORMATION 0x00E0u
#define DO_SEQUENCE_COUNTER 0x00C1u
#define DO_CONFIRMATION_COUNTER 0x00C2u
#define DO_RECOGNITION 0x0066u
#define DO_CAPABILITY 0x0067u     /* A105: from the tables the checks use, card_capability() */
#define DO_CASD_CERTIFICATES 0x7F21u /* "(CASD only)": the CASD's store, '6A88' at any other domain */
#define DO_FORWARDED_CASD 0xBF30u /* GP Amendment A v1.2 clause 3.3.4, at any domain (urdos_casd_forwarded) */
/*
 * Row A161: 'FF 1F' and 'FF 20', "Reserved for ETSI TS 123 048" (TS 102 226 v19 clause
 * 8.2.1.7.0), answered as ETSI TS 123 048 v5.9.0 clauses A.1.1.2.1 and A.1.1.2.2 code them (GPC
 * UICC Configuration v2.0 Table 5-1 lists both): menu_parameters() and old_card_resources().
 */
#define DO_MENU_PARAMETERS 0xFF1Fu
#define DO_CARD_RESOURCES 0xFF20u
/* The application AID's tag in the command data of 'FF1F' (ETSI TS 123 048 v5.9.0 clause A.1.1.2.1). */
#define TAG_MENU_AID 0x4Fu
#define DO_EXTENDED_RESOURCES 0xFF21u
#define DO_INDIVIDUAL_KEY 0x00E1u
#define DO_DEFAULT_KVN 0x00D5u
#define DO_SECURITY_LEVEL 0x00D3u
#define DO_APPLICATIONS 0x2F00u   /* The domains and RFM instances, applications(); the applets */
/*
 * GPCS v2.4 clause 11.3.2.1 (page 176), of a domain with Token Verification "For implementations that
 * support Token Identifier Deny Lists": what STORE DATA 'A0' and 'A1' left in its Data Store, or 'A0
 * 00' for none (clause 11.3.3.1.5: "an empty TLV ('A000') may be returned"); "Any attempt to retrieve
 * the deny list on an SD that does not have the Token Verification privilege shall fail": '6A88'.
 */
#define DO_TOKEN_DENY_LIST 0x00A0u
/* A102: GP Amendment F v1.2 clause 6.2, the SCP11 certificate store of the SK.SD.ECKA the data field names. */
#define DO_SCP11_CERTIFICATES 0xBF21u
/* GP Amendment F v1.2 clause 6.3, GET DATA (CA-KLOC KID-KVN). */
#define DO_CA_KLOC_REFERENCE 0x0083u

/* GPCS Annex H.1.1 and UICC-C v2.0 Tables 3-3 and 3-4: the object identifiers of Card Recognition Data. */
static const uint8_t OID_RECOGNITION[] = { 0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B, 0x01 };
static const uint8_t OID_MANAGEMENT[] = { 0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B, 0x02, 0x02, 0x03 };
static const uint8_t OID_IDENTIFICATION[] = { 0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B, 0x03 };
/*
 * {globalPlatform 4 scp i}: SCP03 with "i" '60'; SCP80 with '00',
 * since "For SCP80 there are no options defined" (GPCS H.4.1).
 */
static const uint8_t OID_SCP03[] = { 0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B, 0x04, 0x03, URDOS_SCP03_I_RMAC_RENC };
static const uint8_t OID_SCP80[] = { 0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B, 0x04, 0x80, 0x00 };
/* SCP11 with the domain's "i" (GP Amendment F v1.2 Table 4-1, urdos_scp11_i; v1.4 b7 S16, urdos_scp11_i_of) in
 * the last octet. */
static const uint8_t OID_SCP11[] = { 0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B, 0x04, 0x11, 0x00 };
/* UICC-C v2.0 page 18: "version 2.0.0 of this configuration would be encoded as '2A 8648 86FC6B 05 04 02 00 00'". */
static const uint8_t OID_CONFIGURATION[] = { 0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B, 0x05, 0x04, 0x02, 0x00, 0x00 };

#define TAG_OID URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_OBJECT_IDENTIFIER)
#define TAG_APP(n) URDOS_DER_TAG(URDOS_DER_APPLICATION_CONSTRUCTED, (n))
#define TAG_PRIVATE(n) URDOS_DER_TAG(URDOS_DER_PRIVATE, (n))
#define TAG_PRIVATE_CONSTRUCTED(n) URDOS_DER_TAG(0xE0u, (n))
#define TAG_CONTEXT(n) URDOS_DER_TAG(URDOS_DER_CONTEXT, (n))
#define TAG_CONTEXT_CONSTRUCTED(n) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (n))

/*
 * UICC-C v2.0 Table 3-3 '66' Card/Chip Details, the OID '2B 06 01 04 01 2A 02 6E 01
 * 03' of the platform's 3.0.x row (page 18 recommends that row); the card's runtime is
 * of the platform's 3.1 (C28), of which the table has no row: the newest row it has.
 */
static const uint8_t OID_RUNTIME_3_0[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x2A, 0x02, 0x6E, 0x01, 0x03 };

/* One OID inside a template of its own ('60', '63', '64', '65', '66' of Table H-1). */
static void oid_in(urdos_der_out *w, urdos_der_tag tag, const uint8_t *oid, size_t len)
{
    size_t mark = urdos_der_out_mark(w);

    urdos_der_out_value(w, TAG_OID, oid, len);
    urdos_der_out_head(w, tag, mark);
}

/*
 * The content of '73' (the writer goes from the end, so the calls are in the reverse of the output):
 * - for the MNO-SD, the issuer domain of the profile, UICC-C v2.0 Table 3-3 (page 17): '06', '60',
 *   '63', Format 1 ("several occurrences of tag '64'", Note 1) with SCP03 first ("'02' or '03'")
 *   then SCP80 ("'80' or '81'"), '65' ("mandatory for new products", CIC v2.1 Note 1) and '66'
 *   Card/Chip Details (A82: the applet runtime is there), both only in a build with the runtime;
 * - for a supplementary domain (and the ISD-A, a supplementary domain at the eUICC's level) UICC-C v2.0 Table 3-4 (page
 *   22) and CIC v2.1 Table 3-6 (page 33), Format 1: '06', '60', '63', a '64' per protocol the domain has, SCP03 (the
 *   table's conditional "x3 yy" row) and SCP80 (its optional further '64': a supplementary domain takes secured packets
 *   at its TARs, UICC-C v2.0 Figure 3-3's APSD 2).
 * Table 3-6 gives '60' a length of 12 where its '06' of 9 octets makes 11: the length the content has is written.
 */
static void recognition(urdos_der_out *w, bool issuer, uint8_t i, uint8_t scp11_i)
{
    uint8_t scp03[sizeof(OID_SCP03)];
    uint8_t scp11[sizeof(OID_SCP11)];

    /* SCP03D-01: the '64' of SCP03 with the domain's own "i" (urdos_domain_scp03_i), '60' unless it names another. */
    memcpy(scp03, OID_SCP03, sizeof(scp03));
    scp03[sizeof(scp03) - 1u] = i;
    /*
     * '66' names the applet runtime and '65' a configuration that requires it (UICC-C v2.0 Table 3-3, page
     * 18: the Java Card OID "Mandatory"), so a build without the runtime (meson option applet_runtime
     * false) writes neither: GPCS v2.4 Table H-1 (page 275) makes both optional (register page UD-24).
     */
    if (issuer && urdos_applet_rt_built()) {
        oid_in(w, TAG_APP(6u), OID_RUNTIME_3_0, sizeof(OID_RUNTIME_3_0));
        oid_in(w, TAG_APP(5u), OID_CONFIGURATION, sizeof(OID_CONFIGURATION));
    }
    /*
     * A further '64' ("Conditional ... OID for Secure Channel Protocol of the Security Domain and its
     * implementation options", GPCS v2.4 Table H-4; Format 1's several '64') after SCP80's, for a domain that holds an
     * SK.SD.ECKA, with its "i"; a domain without one writes the same octets as before.
     */
    if (scp11_i != 0u) {
        memcpy(scp11, OID_SCP11, sizeof(scp11));
        scp11[sizeof(scp11) - 1u] = scp11_i;
        oid_in(w, TAG_APP(4u), scp11, sizeof(scp11));
    }
    oid_in(w, TAG_APP(4u), OID_SCP80, sizeof(OID_SCP80));
    oid_in(w, TAG_APP(4u), scp03, sizeof(scp03));
    oid_in(w, TAG_APP(3u), OID_IDENTIFICATION, sizeof(OID_IDENTIFICATION));
    oid_in(w, TAG_APP(0u), OID_MANAGEMENT, sizeof(OID_MANAGEMENT));
    urdos_der_out_value(w, TAG_OID, OID_RECOGNITION, sizeof(OID_RECOGNITION));
}

#define TAG_RECOGNITION_73 TAG_APP(19u)

/*
 * A101: the CASD's '73', GP Amendment A v1.2 Table 3-1: '06', '60', '63', and '65' with '2A 8648 86FC6B
 * 05' followed by the CASD Capability Information (Tables 3-2, 3-3, urdos_casd_capability). '60' is the
 * card's own management version (Table 3-1 names '02 02 02', UICC Configuration v2.0 Table 3-4 the card's
 * '02 02 03'); no '64': the CASD has no secure channel of its own here. Reverse order, as recognition().
 */
static void casd_recognition(urdos_der_out *w, const urdos_fs *fs, uint8_t domain)
{
    uint8_t configuration[7u + 2u] = { 0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B, 0x05, 0x00, 0x00 };

    urdos_casd_capability(fs, domain, &configuration[7]);
    oid_in(w, TAG_APP(5u), configuration, sizeof(configuration));
    oid_in(w, TAG_APP(3u), OID_IDENTIFICATION, sizeof(OID_IDENTIFICATION));
    oid_in(w, TAG_APP(0u), OID_MANAGEMENT, sizeof(OID_MANAGEMENT));
    urdos_der_out_value(w, TAG_OID, OID_RECOGNITION, sizeof(OID_RECOGNITION));
}

/*
 * The Card Recognition Data of a domain with no key set, the keyless ISD-R and the
 * ECASD without its EUM key set, which have no record to read (urdos_sd_write_recognition needs one). GPCS v2.4 clause
 * 11.3.2.1: "Security Domains shall support at least the following data object tags: ... Tag '66'". The objects are those
 * every '73' of the card writes and that hold for such a domain: '06' {globalPlatform 1}, '60' with the card's management
 * version (OID_MANAGEMENT, as the ISD's and the keyed ECASD's) and '63' {globalPlatform 3} (GPCS v2.4 Table H-1, the
 * '06' in each "Mandatory"). No '64': Table H-1 gives the template no presence of its own, and its note 4 ties it to the
 * domain's protocols, "For a supported Secure Channel Protocol, exactly one Implementation Option shall be supported"; a
 * domain without a key set supports none (INITIALIZE UPDATE has no key set to take), as casd_recognition writes none for
 * the CASD. With key sets the ISD-R and the
 * ECASD write their '64' through recognition(). No '65' or '66': the ISD's configuration and the runtime's details
 * (recognition(), issuer only). Register page UX-12. Reverse order, as recognition().
 */
size_t urdos_sd_write_keyless_recognition(uint8_t *out, size_t cap, bool gp)
{
    urdos_der_out w;
    const uint8_t *data;
    size_t mark;
    size_t len = 0u;

    urdos_der_out_begin(&w, out, cap);
    mark = urdos_der_out_mark(&w);
    oid_in(&w, TAG_APP(3u), OID_IDENTIFICATION, sizeof(OID_IDENTIFICATION));
    oid_in(&w, TAG_APP(0u), OID_MANAGEMENT, sizeof(OID_MANAGEMENT));
    urdos_der_out_value(&w, TAG_OID, OID_RECOGNITION, sizeof(OID_RECOGNITION));
    urdos_der_out_head(&w, TAG_RECOGNITION_73, mark);
    if (gp) {
        urdos_der_out_head(&w, TAG_APP(6u), mark);
    }
    data = urdos_der_out_data(&w, &len);
    if (data == NULL) {
        return 0u;
    }
    memmove(out, data, len);
    return len;
}

/*
 * The '73' of a domain: from the '66' its personalisation stored, when one is there ("Card Recognition Data ... shall
 * also be returned in the response of the SELECT command (sub tag '73' only)", CIC v2.1 clauses 3.2.2 and 3.3.4.1), else
 * the card's own. False when the writer has no room, or a stored '66' holds no '73'.
 */
bool urdos_sd_write_recognition(urdos_der_out *w, const urdos_card *card, uint8_t domain, bool platform)
{
    urdos_fs *fs = urdos_domain_fs(card, platform);
    uint8_t stored[URDOS_SD_STORE_VALUE_MAX];
    size_t stored_len = 0u;
    size_t mark;

    if (fs != NULL && urdos_sd_store_get(fs, domain, DO_RECOGNITION, stored, sizeof(stored), &stored_len)) {
        urdos_der_item item;
        size_t at = 0u;

        while (urdos_der_in_next(stored, stored_len, &at, &item) == URDOS_DER_IN_ITEM) {
            if (item.tag == TAG_RECOGNITION_73) {
                urdos_der_out_raw(w, item.whole, item.whole_length);
                return urdos_der_out_data(w, &mark) != NULL;
            }
        }
        return false;
    }
    mark = urdos_der_out_mark(w);
    if (fs != NULL && urdos_casd_is(card, platform, domain)) {
        casd_recognition(w, fs, domain);
    } else {
        recognition(w, !platform && domain == MNO_SD, urdos_domain_scp03_i(urdos_domain_fs(card, platform), platform, domain),
                    urdos_scp11_i_of(fs, platform, domain));
    }
    urdos_der_out_head(w, TAG_RECOGNITION_73, mark);
    return urdos_der_out_data(w, &mark) != NULL;
}

/* The key versions of a domain's key sets in the order 'E0' lists them, highest first since the writer goes from the end. */
static uint8_t version_at(unsigned i)
{
    /* SCP03's sixteen first in this order, then the DAP set and SCP80's fifteen: the output reads '01' to '0F', '11', '30' to '3F'. */
    if (i < 16u) {
        return (uint8_t)(URDOS_SD_SCP03_LAST - i);
    }
    return (i == 16u) ? URDOS_SD_DAP_VERSION : (uint8_t)(URDOS_SD_SCP80_LAST - (i - 17u));
}
#define VERSIONS 32u

/*
 * A component's length in the Key Information Data (GPCS clause 11.3.3.1.1): its octets, '00' for 256 or more ("the
 * indicated length shall be set to '00' (meaning 'greater than or equal to 256 bytes')"); an ECC public key "excluding
 * coding identifier '04'"; for 'F0' the reference in place of a length.
 */
static size_t info_component(uint8_t *out, const urdos_sd_record *r, uint8_t c)
{
    const urdos_sd_component *k = &r->c[c];

    out[0] = k->type;
    if (k->type == URDOS_KEY_ECC_REFERENCE) {
        memcpy(&out[1], &r->values[k->at], k->len);
        return 1u + k->len;
    }
    if (k->type == URDOS_KEY_ECC_PUBLIC) {
        out[1] = (uint8_t)(k->len - 1u);
        return 2u;
    }
    out[1] = (k->len >= 0x100u) ? 0u : (uint8_t)k->len;
    return 2u;
}

/*
 * GPCS Table 11-28: one 'C0' per key, key identifier, key version, each component's type and length: the key sets,
 * then the records (urdos/sd.h) by version and identifier.
 */
static void key_information(urdos_der_out *w, const urdos_fs *fs, uint8_t domain)
{
    urdos_sd_keyset set;
    urdos_sd_record record;
    uint8_t versions[32];
    uint8_t ids[32];
    unsigned n = 0u;
    unsigned i;
    uint8_t k;
    uint8_t version = 0u;
    uint8_t id = 0u;

    /* The records last in the output, so first here, in reverse of their order. */
    while (n < sizeof(versions) && urdos_sd_record_next(fs, domain, &version, &id)) {
        /* A102: an SCP11 certificate store (KID + '80', core/src/sd_scp11.c) is no key. */
        if (id >= 0x80u) {
            continue;
        }
        versions[n] = version;
        ids[n] = id;
        n++;
    }
    for (i = n; i > 0u; i--) {
        uint8_t info[2u + 2u * URDOS_SD_COMPONENTS_MAX + 1u];
        size_t len = 2u;
        uint8_t c;

        if (!urdos_sd_record_read(fs, domain, versions[i - 1u], ids[i - 1u], &record)) {
            continue;
        }
        info[0] = record.id;
        info[1] = record.version;
        for (c = 0u; c < record.count; c++) {
            len += info_component(&info[len], &record, c);
        }
        urdos_der_out_value(w, TAG_PRIVATE(0u), info, len);
    }
    urdos_wipe(&record, sizeof(record));
    for (i = 0u; i < VERSIONS; i++) {
        uint8_t v = version_at(i);

        if (!urdos_sd_keyset_read(fs, domain, v, &set)) {
            continue;
        }
        for (k = URDOS_SD_KEYS; k > 0u; k--) {
            const urdos_sd_key *key = &set.keys[k - 1u];
            uint8_t info[4];

            if (key->type == 0u) {
                continue;
            }
            info[0] = k;
            info[1] = v;
            info[2] = key->type;
            info[3] = key->len;
            urdos_der_out_value(w, TAG_PRIVATE(0u), info, sizeof(info));
        }
    }
    urdos_wipe(&set, sizeof(set));
}

/* The free non-volatile memory that "shall be at least available": the room of the file system, and no more than the platform can still give its pages. */
static uint32_t free_memory(const urdos_card *card, const urdos_fs *fs)
{
    uint32_t free_octets = urdos_fs_room(fs);

    if (card->platform != NULL) {
        uint32_t pages = (uint32_t)urdos_platform_room_pages(card->platform) * card->platform->unit;

        if (pages < free_octets) {
            free_octets = pages;
        }
    }
    return free_octets;
}

/*
 * 'FF21' (TS 102 226 v19 clause 8.2.1.7.2) as EUICCInfo2 has it (core/src/isdr.c): no application installed, '82' the
 * free non-volatile memory (free_memory), '83' no volatile memory an application could have.
 */
static void card_resources(urdos_der_out *w, urdos_card *card, const urdos_fs *fs)
{
    static const uint8_t none[1] = { 0x00u };
    static const uint8_t no_volatile[4] = { 0u, 0u, 0u, 0u };
    uint32_t free_octets = free_memory(card, fs);
    uint8_t value[4];

    value[0] = (uint8_t)(free_octets >> 24);
    value[1] = (uint8_t)(free_octets >> 16);
    value[2] = (uint8_t)(free_octets >> 8);
    value[3] = (uint8_t)free_octets;
    urdos_der_out_value(w, TAG_CONTEXT(3u), no_volatile, sizeof(no_volatile));
    urdos_der_out_value(w, TAG_CONTEXT(2u), value, sizeof(value));
    urdos_der_out_value(w, TAG_CONTEXT(1u), none, sizeof(none));
}

uint16_t urdos_sd_free_two_octets(uint32_t free_octets)
{
    return (free_octets > 0xFFFFu) ? (uint16_t)0xFFFFu : (uint16_t)free_octets;
}

/*
 * Row A161: 'FF20', ETSI TS 123 048 v5.9.0 clause A.1.1.2.2: "Free E2PROM" in 2 octets, the free non-volatile memory of
 * free_memory() and 'FF FF' when it is more (UX-70), and the "Number of installed applets", the instances of the enabled
 * profile's registry and of the ISD-A's, at most 255. Three octets, as GPC UICC Configuration v2.0 Table 5-1 gives the
 * object's length.
 */
/* The number of installed applets in one octet: both sides' instances fit it. */
_Static_assert(2u * URDOS_APPLET_INSTANCES_MAX <= 0xFFu, "the applets of 'FF 20' in one octet");

static void old_card_resources(urdos_der_out *w, urdos_card *card, const urdos_fs *fs)
{
    uint16_t two = urdos_sd_free_two_octets(free_memory(card, fs));
    uint8_t value[3];
    unsigned applets = 0u;
    unsigned side;

    for (side = 0u; side < 2u; side++) {
        uint16_t owner = 0u;
        uint8_t i;

        if (!urdos_sd_load_owner(card, side != 0u, &owner)) {
            continue;
        }
        for (i = 0u; i < URDOS_APPLET_INSTANCES_MAX; i++) {
            urdos_applet_record e;

            if (urdos_applet_rt_applet_at(card, owner, i, &e)) {
                applets++;
            }
        }
    }
    value[0] = (uint8_t)(two >> 8);
    value[1] = (uint8_t)two;
    value[2] = (uint8_t)applets;
    urdos_der_out_raw(w, value, sizeof(value));
}

/*
 * Row A161: 'FF1F', ETSI TS 123 048 v5.9.0 clause A.1.1.2.1: the command data '4F', the length and the AID of an applet (5 to
 * 16 octets); the answer its menu items, each its position and identifier, as initMenuEntry registered them (TS 102 241
 * v18.1 clause 6.7.1.1; urdos_sd_menu_entries, whatever their state). An AID of no applet, or of one with no menu entry:
 * '6A88' ("Referenced data not found", GPCS v2.4 Table 11-31); command data of another form: '6A80'.
 */
static urdos_sw menu_parameters(urdos_der_out *w, urdos_card *card, const urdos_command *cmd)
{
    urdos_sd_menu_entry menu[URDOS_SD_MENU_ENTRIES_MAX];
    uint8_t items[2u * URDOS_SD_MENU_ENTRIES_MAX];
    size_t count;
    size_t i;

    if (cmd->data == NULL || cmd->data_len < 2u || cmd->data[0] != TAG_MENU_AID || cmd->data[1] != cmd->data_len - 2u || cmd->data[1] < 5u ||
        cmd->data[1] > 16u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    count = urdos_sd_menu_entries(card, &cmd->data[2], cmd->data[1], menu, URDOS_SD_MENU_ENTRIES_MAX);
    if (count == 0u) {
        return URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    }
    for (i = 0u; i < count; i++) {
        items[2u * i] = menu[i].position;
        items[2u * i + 1u] = menu[i].identifier;
    }
    urdos_der_out_raw(w, items, 2u * count);
    return URDOS_SW_OK;
}

/* The attributes of 'B7' that were given at loading ('96', '97', '98', GPCS page 180), behind '82' and '83'. */
static void key_attributes(urdos_der_out *w, const urdos_sd_key_attributes *a, uint8_t id, uint8_t version)
{
    if (a->details_len != 0u) {
        urdos_der_out_value(w, TAG_CONTEXT(0x18u), a->details, a->details_len);
    }
    if (a->purpose_len == 2u) {
        urdos_der_out_value(w, TAG_CONTEXT(0x17u), a->purpose, 2u);
    }
    if (a->access_given != 0u) {
        urdos_der_out_value(w, TAG_CONTEXT(0x16u), &a->access, 1u);
    }
    urdos_der_out_value(w, TAG_CONTEXT(3u), &version, 1u);
    urdos_der_out_value(w, TAG_CONTEXT(2u), &id, 1u);
}

/* '81' "1 or 2" octets: the length as an unsigned number in the fewest octets. */
static void length_value(urdos_der_out *w, uint16_t len)
{
    uint8_t v[2];

    v[0] = (uint8_t)(len >> 8);
    v[1] = (uint8_t)len;
    if (len > 0xFFu) {
        urdos_der_out_value(w, TAG_CONTEXT(1u), v, 2u);
    } else {
        urdos_der_out_value(w, TAG_CONTEXT(1u), &v[1], 1u);
    }
}

/*
 * 'E1' (GPCS clause 11.3.3.1.2, Tables 11-27b and 11-29b, page 180): the data field 'D0' the key identifier, 'D2' the
 * key version, one octet each, in that order and nothing else ('6A80'); a key that is not there "shall be rejected"
 * ('6A88'). 'B7' holds '82', '83' and the attributes given at loading (no key set here keeps a Sequence Counter, "i"
 * '60': no 'C1'); one 'B9' per component with '80' and '81', for a key referencing curve parameters the second 'B9' with
 * '80' 'F0' and '85'.
 */
static urdos_sw individual_key(urdos_der_out *w, const urdos_fs *fs, uint8_t domain, const urdos_command *cmd)
{
    urdos_der_item id;
    urdos_der_item kvn;
    urdos_der_item extra;
    urdos_sd_keyset set;
    urdos_sd_record record;
    size_t at = 0u;
    size_t attributes;
    uint8_t one;
    urdos_sw sw = URDOS_SW_OK;

    if (cmd->data == NULL || urdos_der_in_next(cmd->data, cmd->data_len, &at, &id) != URDOS_DER_IN_ITEM
        || urdos_der_in_next(cmd->data, cmd->data_len, &at, &kvn) != URDOS_DER_IN_ITEM
        || urdos_der_in_next(cmd->data, cmd->data_len, &at, &extra) != URDOS_DER_IN_END || id.tag != TAG_PRIVATE(0x10u)
        || kvn.tag != TAG_PRIVATE(0x12u) || id.length != 1u || kvn.length != 1u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    memset(&record, 0, sizeof(record));
    if (urdos_sd_record_read(fs, domain, kvn.value[0], id.value[0], &record)) {
        uint8_t c;

        for (c = record.count; c > 0u; c--) {
            const urdos_sd_component *k = &record.c[c - 1u];

            attributes = urdos_der_out_mark(w);
            if (k->type == URDOS_KEY_ECC_REFERENCE) {
                urdos_der_out_value(w, TAG_CONTEXT(5u), &record.values[k->at], k->len);
            } else {
                length_value(w, k->len);
            }
            urdos_der_out_value(w, TAG_CONTEXT(0u), &k->type, 1u);
            urdos_der_out_head(w, TAG_CONTEXT_CONSTRUCTED(25u), attributes);
        }
        attributes = urdos_der_out_mark(w);
        key_attributes(w, &record.attr, id.value[0], kvn.value[0]);
        urdos_der_out_head(w, TAG_CONTEXT_CONSTRUCTED(23u), attributes);
    } else if (id.value[0] == 0u || id.value[0] > URDOS_SD_KEYS || !urdos_sd_keyset_read(fs, domain, kvn.value[0], &set)
               || set.keys[id.value[0] - 1u].type == 0u) {
        sw = URDOS_SW_REFERENCED_DATA_NOT_FOUND;
    } else {
        const urdos_sd_key *key = &set.keys[id.value[0] - 1u];

        attributes = urdos_der_out_mark(w);
        length_value(w, key->len);
        one = key->type;
        urdos_der_out_value(w, TAG_CONTEXT(0u), &one, 1u);
        urdos_der_out_head(w, TAG_CONTEXT_CONSTRUCTED(25u), attributes);
        attributes = urdos_der_out_mark(w);
        key_attributes(w, &key->attr, id.value[0], kvn.value[0]);
        urdos_der_out_head(w, TAG_CONTEXT_CONSTRUCTED(23u), attributes);
    }
    urdos_wipe(&set, sizeof(set));
    urdos_wipe(&record, sizeof(record));
    return sw;
}

/*
 * '67' Card Capability Information (A105): GPCS Annex H.4 Table H-5 (page 280) with UICC-C v2.0 clause
 * 3.2.2 (pages 18 and 19: "For new products, it shall be possible to retrieve Card Capability Information
 * using a GET DATA command requesting tag '67'"), each tag made from what the card's own checks hold:
 * - 'A0' per protocol (Table H-6): SCP03 '80' '03', '81' the "i" every domain is made with (the one INITIALIZE
 *   UPDATE offers), '82' the key sizes complete() and PUT KEY take (16, 24, 32: Table H-7 '07'); SCP80 '80'
 *   '80', '81' empty ("For SCP80 there are no options defined. Therefore, for SCP80 the length should be 0");
 * - '81' the privileges a supplementary domain may be given: each privilege of the card's table that
 *   urdos_privileges_check takes for URDOS_PRIV_KIND_SSD with what it needs; '82' those an application may be given: each
 *   one of the table the card supports (not NOT_SUPPORTED), less Security Domain's own and Card Lock, Card Terminate and
 *   Final Application, black for "Applications inside a Profile" in SGP.02 v4.3 Table 233;
 * - '83' the LFDBH algorithms the load verifies (H.4.3): SHA-256 '02', SHA-384 '03', SHA-512 '04'
 *   (core/src/sd_load.c, urdos_hash_read; UICCC-06);
 * - '84' (Table H-8) AES-128, AES-192, AES-256 and "ICV supported" for the Ciphered Load File Data Block;
 * - '87' (Tables H-9, H-10, byte 2 zero and left out) the schemes core/src/dap.c verifies for DAPs: RSA-1024 PKCS#1 v1.5
 *   SHA-1 (DEPRECATED, as CIC v2.1 Table 4-2 still names it), RSA above 1024 PSS SHA-256, CMAC with AES-128, -192, -256,
 *   ECDSA on ECC-256 with SHA-256; '85' the same for tokens (CCI_TOKENS); '86' the receipts' CMAC
 *   with AES-128, -192, -256 (B7);
 * - '88' the Key Parameter References the ECDSA of tokens and DAPs works on (Table B-2): P-256 '00', brainpoolP256r1
 *   '03'; '89' absent (no ELF Upgrade);
 * - '8A' Table H-11: Key Purpose (b5), which PUT KEY and STORE DATA check (core/src/sd_key.c).
 */
#define CCI_LFDBH_SHA256 0x02u
#define CCI_LFDBH_SHA384 0x03u
#define CCI_LFDBH_SHA512 0x04u
#define CCI_LFDB_CIPHERS 0x8Eu
#define CCI_SIGNATURES 0x7Bu
#define CCI_RECEIPTS 0x38u
/*
 * '85' (Table H-9, page 285): the same schemes as '87', RSA above 1024 bits (b2) included: a 2048-bit RSA
 * token is 256 octets and the INSTALL or DELETE that carries it goes in a chain of GPCS v2.4 clause 11.1.5.1
 * (core/src/sd_chain.c; CIC v2.1 clause 5.1: mandatory once 2048-bit RSA verification is supported).
 */
#define CCI_TOKENS 0x7Bu
#define CCI_KEY_SIZES 0x07u
#define CCI_KEY_PURPOSE 0x10u

static uint32_t privileges_for_ssd(void)
{
    uint32_t out = 0u;
    unsigned n;

    for (n = 0u; n < URDOS_PRIVILEGE_COUNT; n++) {
        urdos_privilege_info info;
        uint32_t mask;
        uint8_t octets[URDOS_PRIVILEGES_LEN];

        if (!urdos_privilege_row(n, &info)) {
            continue;
        }
        mask = info.mask | urdos_privilege_needs(info.mask) | (uint32_t)URDOS_PRIV_SECURITY_DOMAIN | (uint32_t)URDOS_PRIV_TRUSTED_PATH;
        octets[0] = (uint8_t)(mask >> 16);
        octets[1] = (uint8_t)(mask >> 8);
        octets[2] = (uint8_t)mask;
        if (urdos_privileges_check(URDOS_PRIV_KIND_SSD, octets, NULL) == URDOS_PRIV_OK) {
            out |= info.mask;
        }
    }
    return out;
}

static uint32_t privileges_for_applications(void)
{
    uint32_t out = 0u;
    uint32_t black = (uint32_t)URDOS_PRIV_CARD_LOCK | (uint32_t)URDOS_PRIV_CARD_TERMINATE | (uint32_t)URDOS_PRIV_FINAL_APPLICATION |
                     (uint32_t)URDOS_PRIV_SECURITY_DOMAIN;
    unsigned n;

    for (n = 0u; n < URDOS_PRIVILEGE_COUNT; n++) {
        urdos_privilege_info info;

        if (urdos_privilege_row(n, &info) && info.state != URDOS_PRIV_NOT_SUPPORTED && (info.mask & black) == 0u &&
            (urdos_privilege_needs(info.mask) & (uint32_t)URDOS_PRIV_SECURITY_DOMAIN) == 0u) {
            out |= info.mask;
        }
    }
    return out;
}

static void privileges_value(urdos_der_out *w, urdos_der_tag tag, uint32_t mask)
{
    uint8_t v[3];

    v[0] = (uint8_t)(mask >> 16);
    v[1] = (uint8_t)(mask >> 8);
    v[2] = (uint8_t)mask;
    urdos_der_out_value(w, tag, v, sizeof(v));
}

static void card_capability(urdos_der_out *w)
{
    static const uint8_t scp03[1] = { 0x03u };
    /*
     * SCP03D-01: every "i" of Table 5-1 a domain's install parameters may name and INITIALIZE UPDATE serves:
     * random ('00') and pseudo-random ('10') challenge (CIC v2.1 clause 3.1.2: "mandatory support"), each
     * with R-MAC ('20', '30') and R-MAC with R-ENCRYPTION ('60', '70'); '60' stays the default.
     */
    static const uint8_t scp03_i[6] = { 0x00u, 0x10u, 0x20u, 0x30u, 0x60u, 0x70u };
    static const uint8_t key_sizes[1] = { CCI_KEY_SIZES };
    static const uint8_t scp80[1] = { 0x80u };
    static const uint8_t lfdbh[3] = { CCI_LFDBH_SHA256, CCI_LFDBH_SHA384, CCI_LFDBH_SHA512 };
    static const uint8_t lfdb_ciphers[1] = { CCI_LFDB_CIPHERS };
    static const uint8_t signatures[1] = { CCI_SIGNATURES };
    static const uint8_t receipts[1] = { CCI_RECEIPTS };
    static const uint8_t tokens[1] = { CCI_TOKENS };
    static const uint8_t curves[2] = { 0x00u, 0x03u };
    static const uint8_t features[1] = { CCI_KEY_PURPOSE };
    size_t mark;

    urdos_der_out_value(w, TAG_CONTEXT(0x0Au), features, sizeof(features));
    /* GP Amendment H v1.1 Table 3-1, '89' when the card supports the ELF Upgrade Process; Table 3-2's options. */
    if (urdos_elf_upgrade_on()) {
        static const uint8_t elf[2] = { URDOS_ELF_CAPABILITY_VERSION, URDOS_ELF_CAPABILITY_OPTIONS };

        urdos_der_out_value(w, TAG_CONTEXT(URDOS_ELF_CAPABILITY_TAG & 0x1Fu), elf, sizeof(elf));
    }
    urdos_der_out_value(w, TAG_CONTEXT(8u), curves, sizeof(curves));
    urdos_der_out_value(w, TAG_CONTEXT(7u), signatures, sizeof(signatures));
    urdos_der_out_value(w, TAG_CONTEXT(6u), receipts, sizeof(receipts));
    urdos_der_out_value(w, TAG_CONTEXT(5u), tokens, sizeof(tokens));
    urdos_der_out_value(w, TAG_CONTEXT(4u), lfdb_ciphers, sizeof(lfdb_ciphers));
    urdos_der_out_value(w, TAG_CONTEXT(3u), lfdbh, sizeof(lfdbh));
    privileges_value(w, TAG_CONTEXT(2u), privileges_for_applications());
    privileges_value(w, TAG_CONTEXT(1u), privileges_for_ssd());
    mark = urdos_der_out_mark(w);
    urdos_der_out_value(w, TAG_CONTEXT(1u), NULL, 0u);
    urdos_der_out_value(w, TAG_CONTEXT(0u), scp80, sizeof(scp80));
    urdos_der_out_head(w, TAG_CONTEXT_CONSTRUCTED(0u), mark);
    mark = urdos_der_out_mark(w);
    urdos_der_out_value(w, TAG_CONTEXT(2u), key_sizes, sizeof(key_sizes));
    urdos_der_out_value(w, TAG_CONTEXT(1u), scp03_i, sizeof(scp03_i));
    urdos_der_out_value(w, TAG_CONTEXT(0u), scp03, sizeof(scp03));
    urdos_der_out_head(w, TAG_CONTEXT_CONSTRUCTED(0u), mark);
}

/*
 * '2F00' (GPCS clause 11.3.2.1, page 176; clause 11.3.3.1.4, Table 11-30, page 180): a '61' with
 * the '4F' of each application: with Global Registry every application of the profile, the domain
 * included; else those associated with the domain, and the domain itself when it is associated with
 * itself. The applications this card registers are its domains and its RFM instances (urdos/sd.h),
 * and the applet runtime's instances (urdos/applet_rt.h), associated with the domain by their 'CC'.
 */
#define TAG_APPLICATION_TEMPLATE URDOS_DER_TAG(URDOS_DER_APPLICATION_CONSTRUCTED, 1u)
#define TAG_APPLICATION_AID URDOS_DER_TAG(0x40u, 15u)

static void application(urdos_der_out *w, const uint8_t *aid, uint8_t len)
{
    size_t mark = urdos_der_out_mark(w);

    urdos_der_out_value(w, TAG_APPLICATION_AID, aid, len);
    urdos_der_out_head(w, TAG_APPLICATION_TEMPLATE, mark);
}

static urdos_sw applications(urdos_der_out *w, urdos_card *card, bool platform, uint8_t domain, const urdos_sd *me, const urdos_command *cmd)
{
    const urdos_fs *fs = urdos_domain_fs(card, platform);
    uint16_t owner = 0u;
    static const uint8_t TAG_LIST[2] = { 0x5Cu, 0x00u };
    bool global = urdos_privilege_held(me->privileges, (uint32_t)URDOS_PRIV_GLOBAL_REGISTRY);
    urdos_sd sd;
    urdos_rfm rfm;
    unsigned i;

    /* "a tag list shall be present and coded as '5C 00'" (clause 11.3.2.2). */
    if (cmd->data == NULL || cmd->data_len != sizeof(TAG_LIST) || memcmp(cmd->data, TAG_LIST, sizeof(TAG_LIST)) != 0) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* Written last to first: the applets after the RFM instances. */
    if (urdos_sd_load_owner(card, platform, &owner)) {
        for (i = URDOS_APPLET_INSTANCES_MAX; i > 0u; i--) {
            urdos_applet_record e;

            if (urdos_applet_rt_applet_at(card, owner, (uint8_t)(i - 1u), &e) &&
                (global || (e.sd_aid_len == me->aid_len && memcmp(e.sd_aid, me->aid, me->aid_len) == 0))) {
                application(w, e.aid, e.aid_len);
            }
        }
    }
    for (i = URDOS_RFM_MAX; i > 0u; i--) {
        if (urdos_rfm_read(fs, (uint8_t)(i - 1u), &rfm) && (global || rfm.sd == domain) && rfm.aid_len != 0u) {
            application(w, rfm.aid, rfm.aid_len);
        }
    }
    for (i = URDOS_SD_MAX; i > 0u; i--) {
        uint8_t index = (uint8_t)(i - 1u);

        if (!urdos_sd_read(fs, index, &sd)) {
            continue;
        }
        if (global || (index == domain ? sd.associated == domain : sd.associated == domain)) {
            application(w, sd.aid, sd.aid_len);
        }
    }
    return URDOS_SW_OK;
}

/*
 * The tag P1 and P2 name, as the writer takes it (GPCS clause 11.3.2.1: "'00' or high order tag value"): one octet in
 * P2 when P1 is '00', else the two octets of a tag with the number in its second (ITU-T X.690 (02/2021) clause 8.1.2.4).
 * Called only for an object the domain answers, each of which is one of the two shapes.
 */
static urdos_der_tag object_tag(uint8_t p1, uint8_t p2)
{
    if (p1 == 0u) {
        return URDOS_DER_TAG(p2 & 0xE0u, p2 & 0x1Fu);
    }
    return URDOS_DER_TAG(p1 & 0xE0u, p2);
}

/*
 * GET DATA (GPCS clause 11.3, CIC v2.1 clause 5.5). "The GET DATA command can be issued even if no Secure Channel Session
 * was previously established" (clause 5.5.2): no level is asked of the transport. With a GlobalPlatform class the
 * object goes out as its TLV, with an ISO class its value alone (clause 5.5.2.4, GPCS clause 11.3.3.1); an object the
 * domain does not have '6A88' (Table 11-31). A data field is for 'E1' alone (GPCS clause 11.3.2.2: "shall be empty").
 */
urdos_sw urdos_sd_get_data(urdos_card *card, const urdos_sd_call *call, const urdos_command *cmd, urdos_response *resp)
{
    uint8_t out[ANSWER_MAX];
    uint8_t div[URDOS_SCP03_DIVERSIFICATION];
    urdos_der_out w;
    urdos_sd sd;
    size_t room = (call->response_room < ANSWER_MAX) ? call->response_room : ANSWER_MAX;
    size_t mark;
    size_t len = 0u;
    const uint8_t *data;
    unsigned tag = ((unsigned)cmd->p1 << 8) | cmd->p2;
    bool iso = (cmd->cla & CLA_PROPRIETARY) == 0u;
    uint8_t key_domain = 0u;
    uint8_t version = 0u;
    uint8_t value[2];
    urdos_sw sw = URDOS_SW_OK;
    /* An answer in its own form (the CASD store's certificates, 'BF30' or its object alone), not wrapped again. */
    bool own_form = false;

    resp->len = 0u;
    if (cmd->ins == INS_GET_DATA_ODD) {
        return URDOS_SW_INS_NOT_SUPPORTED;
    }
    if (!urdos_sd_read(urdos_domain_fs(card, call->platform), call->domain, &sd)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (tag != DO_INDIVIDUAL_KEY && tag != DO_APPLICATIONS && tag != DO_SCP11_CERTIFICATES && tag != DO_CA_KLOC_REFERENCE &&
        tag != DO_FORWARDED_CASD && tag != DO_MENU_PARAMETERS && cmd->data_len != 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    urdos_der_out_begin(&w, out, room);
    mark = urdos_der_out_mark(&w);
    /*
     * What the domain's personalisation stored, first (GPCS v2.4 clause 11.11.2.3: "the GET DATA command (indicating this
     * tag in P1-P2) shall return the data object that was previously stored"): a stored '66' replaces the card's own; the
     * objects the card makes itself are never in the store (urdos/sd.h).
     */
    {
        uint8_t stored[URDOS_SD_STORE_VALUE_MAX];
        size_t stored_len = 0u;

        if (tag <= 0xFFFFu && urdos_sd_store_get(urdos_domain_fs(card, call->platform), call->domain, (uint16_t)tag, stored, sizeof(stored), &stored_len)) {
            urdos_der_out_raw(&w, stored, stored_len);
            tag = DO_STORED;
        }
    }
    switch (tag) {
    case DO_STORED:
        break;
    case DO_DIVERSIFICATION:
        /* CIC v2.1 clause 3.2.5.1: the 10 octets INITIALIZE UPDATE returns (core/src/domain.c). */
        (void)urdos_domain_default_key_set(card, call->domain, call->platform, &key_domain, &version, div);
        urdos_der_out_raw(&w, div, sizeof(div));
        break;
    case DO_KEY_INFORMATION:
        /* CIC v2.1 clause 5.5.2.2: no keys, 'E000' with a GlobalPlatform class, an empty response with an ISO one. */
        key_information(&w, urdos_domain_fs(card, call->platform), call->domain);
        break;
    case DO_SEQUENCE_COUNTER:
        /*
         * CIC v2.1 clause 5.5.2.2: "If the Security Domain supports SCP03 in pseudo-random mode, then the three-byte
         * sequence counter" of the Default Key Set; a domain whose "i" has the pseudo-random option
         * (urdos_domain_scp03_i) answers the counter of the key set INITIALIZE UPDATE P1 '00' takes; a domain in random
         * mode keeps none: Table 5-1 has the object "(if the SD supports SCP02 or SCP03 in pseudo random mode)", '6A88'.
         */
        if (!urdos_domain_default_key_set(card, call->domain, call->platform, &key_domain, &version, div) ||
            (urdos_domain_scp03_i(urdos_domain_fs(card, call->platform), call->platform, call->domain) & URDOS_SCP03_I_PSEUDO_RANDOM) == 0u) {
            sw = URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        } else {
            urdos_sd_keyset set;

            if (!urdos_sd_keyset_read(urdos_domain_fs(card, call->platform), key_domain, version, &set)) {
                sw = URDOS_SW_REFERENCED_DATA_NOT_FOUND;
            } else {
                urdos_der_out_raw(&w, set.counter, URDOS_SCP03_SEQUENCE);
            }
            urdos_wipe(&set, sizeof(set));
        }
        break;
    case DO_CONFIRMATION_COUNTER:
        /*
         * CIC v2.1 clause 5.5.2.2: only with the Receipt Generation privilege. (B7) the counter is the
         * generator's Data Store object (core/src/token.c), answered above once a receipt was made; zero before.
         */
        if (!urdos_privilege_held(sd.privileges, (uint32_t)URDOS_PRIV_RECEIPT_GENERATION)) {
            sw = URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        } else {
            value[0] = 0u;
            value[1] = 0u;
            urdos_der_out_raw(&w, value, 2u);
        }
        break;
    case DO_RECOGNITION:
        (void)urdos_sd_write_recognition(&w, card, call->domain, call->platform);
        break;
    case DO_CAPABILITY:
        /* GPCS clause 11.3.2.1: "The Issuer Security Domain may support ... Tag '67'": the card's, from any domain. */
        card_capability(&w);
        break;
    case DO_APPLICATIONS:
        sw = applications(&w, card, call->platform, call->domain, &sd, cmd);
        break;
    case DO_EXTENDED_RESOURCES:
        card_resources(&w, card, urdos_domain_fs(card, call->platform));
        break;
    case DO_MENU_PARAMETERS:
        /* TS 123 048 gives the items alone, as the data of the response (A.1.1.2.1), with no tag around them. */
        sw = menu_parameters(&w, card, cmd);
        own_form = true;
        break;
    case DO_CARD_RESOURCES:
        /* Three octets, the data of the response (A.1.1.2.2; GPC UICC Configuration v2.0 Table 5-1, "Length 3"). */
        old_card_resources(&w, card, urdos_domain_fs(card, call->platform));
        own_form = true;
        break;
    case DO_INDIVIDUAL_KEY:
        sw = individual_key(&w, urdos_domain_fs(card, call->platform), call->domain, cmd);
        break;
    case DO_DEFAULT_KVN:
        /* GPCS clause 11.3.2.1: the version of the Default Secure Channel Key Set, the one INITIALIZE UPDATE takes for P1 '00'. */
        if (!urdos_domain_default_key_set(card, call->domain, call->platform, &key_domain, &version, div)) {
            sw = URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        } else {
            urdos_der_out_raw(&w, &version, 1u);
        }
        break;
    case DO_SCP11_CERTIFICATES: {
        /* Table 6-4: 'BF21' with the store's '7F21' certificates, from the chain's first to CERT.SD.ECKA. */
        uint8_t certificates[ANSWER_MAX];
        size_t got = 0u;

        sw = urdos_scp11_certificates(urdos_domain_fs(card, call->platform), call->domain, cmd->data, cmd->data_len, certificates,
                                      sizeof(certificates), &got);
        if (sw == URDOS_SW_OK) {
            urdos_der_out_raw(&w, certificates, got);
        }
        break;
    }
    case DO_CA_KLOC_REFERENCE: {
        /* Table 6-6: KID KVN; the tag '83' is put around it below. */
        uint8_t reference[2];
        size_t got = 0u;

        sw = urdos_scp11_ca_reference(urdos_domain_fs(card, call->platform), call->domain, cmd->data, cmd->data_len, reference, sizeof(reference),
                                      &got);
        if (sw == URDOS_SW_OK) {
            urdos_der_out_raw(&w, reference, got);
        }
        break;
    }
    case DO_CASD_CERTIFICATES: {
        /* GP Amendment A v1.2 clause 3.3.2, "the entire content of the CASD certificate store". */
        uint8_t store[ANSWER_MAX];
        size_t got = 0u;

        if (!urdos_casd_is(card, call->platform, call->domain)) {
            sw = URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        } else {
            sw = urdos_casd_certificates(urdos_domain_fs(card, call->platform), call->domain, store, sizeof(store), &got);
        }
        if (sw == URDOS_SW_OK) {
            urdos_der_out_raw(&w, store, got);
        }
        own_form = true;
        break;
    }
    case DO_FORWARDED_CASD: {
        uint8_t forwarded[ANSWER_MAX];
        size_t got = 0u;

        sw = urdos_casd_forwarded(card, cmd->data, cmd->data_len, !iso, forwarded, sizeof(forwarded), &got);
        if (sw == URDOS_SW_OK) {
            urdos_der_out_raw(&w, forwarded, got);
        }
        own_form = true;
        break;
    }
    case DO_TOKEN_DENY_LIST:
        if (!urdos_privilege_held(sd.privileges, (uint32_t)URDOS_PRIV_TOKEN_VERIFICATION)) {
            sw = URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        }
        break;
    case DO_SECURITY_LEVEL:
        /* GPCS clause 11.3.2.1 'D3' and Table 10-1 (page 153): the level the transport protects the command at. */
        value[0] = call->level;
        urdos_der_out_raw(&w, value, 1u);
        break;
    default:
        /* DO_IIN, DO_CIN, DO_SD_MANAGER_URL and every tag no table has. */
        sw = URDOS_SW_REFERENCED_DATA_NOT_FOUND;
        break;
    }
    urdos_wipe(div, sizeof(div));
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* Clause 11.3.3.1: the object as its TLV with a GlobalPlatform class, "except where P1-P2 are set to '2F 00'". */
    if (!iso && tag != DO_APPLICATIONS && !own_form) {
        urdos_der_out_head(&w, object_tag(cmd->p1, cmd->p2), mark);
    }
    data = urdos_der_out_data(&w, &len);
    /* GPCS clause 11.1.5: 256 octets of response data at most; more than the transport carries is no answer ('6400'). */
    if (data == NULL || len > room) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    memcpy(resp->buf, data, len);
    resp->len = (uint16_t)len;
    return URDOS_SW_OK;
}
