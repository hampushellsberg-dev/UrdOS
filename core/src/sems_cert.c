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
 * UrdOS: CERT.SP.AUT, its chain and the Card Content Management rights it carries (GP Amendment I v1.2,
 * "Amd I", clauses 4.4, 4.5.2 and 4.5.2.1, Tables 4-2 to 4-8, pages 28 and 32-38; rows A447 and A448).
 *
 * A certificate is read in memory whole with the tree's DER reader (urdos/der_out.h: the shortest
 * forms of tag and length), held to Table 4-2 member by member in the table's order, and verified
 * over Table 4-3: "The signature is computed using ECDSA, specified in [GPCS] section B.4.3, on
 * all inner TLVs ('93'... '7F49') excluding tag '5F37'" (page 33). '5F37' stands between '53' and
 * '7F49', so the signed octets are two spans of the value: the members before '5F37', then '7F49'.
 *
 * The rights are evaluated over the '53' of every certificate of the chain: "The most constrained permission over the
 * CERT.SP.AUT certificate of the chain is considered" (page 35). Nothing of them is kept past the script: "The SEMS shall
 * not track the rights and licenses stored in CERT.SP.AUT embedded in previous SEMS scripts" (page 28).
 */
#include <string.h>

#include "internal.h"
#include "urdos/crypto.h"
#include "urdos/der_out.h"
#include "urdos/package.h"
#include "urdos/rsp_pki.h"
#include "urdos/sems.h"
#include "urdos/wipe.h"

/* A tag of the tables (one octet, or two with the number in the second) as the DER reader gives it. */
static urdos_der_tag gp_tag(uint16_t tag)
{
    if (tag > 0xFFu) {
        return URDOS_DER_TAG((uint8_t)(tag >> 8) & 0xE0u, (uint8_t)(tag & 0xFFu));
    }
    return URDOS_DER_TAG((uint8_t)tag & 0xE0u, (uint8_t)(tag & 0x1Fu));
}

#define TAG_CERTIFICATE 0x7F21u
#define TAG_POINT 0x86u     /* Table 4-2 '7F49': "Public key PK.SP.AUT coded as '04' || X || Y" */
#define TAG_KEY_TYPE 0x8Fu  /* "Key type according to [GPCS] Table B-2" */
#define USAGE_SIGNATURE 0x82u
#define UNCOMPRESSED 0x04u
#define AID_MIN 5u
#define AID_MAX 16u

typedef struct {
    uint16_t tag;
    uint16_t min;
    uint16_t max;
    bool mandatory;
} member_row;

static const member_row MEMBERS[URDOS_SEMS_MEMBER_COUNT] = {
#define X(tag, name, min, max, mandatory) { (tag), (min), (max), (mandatory) },
    URDOS_SEMS_CERT_ROWS(X)
#undef X
};

typedef struct {
    uint16_t tag;
    uint8_t min;
    uint8_t max;
    bool many;
} permission_row;

static const permission_row PERMISSIONS[] = {
#define X(tag, name, min, max, many) { (tag), (min), (max), (many) },
    URDOS_SEMS_PERMISSION_ROWS(X)
#undef X
};
#define PERMISSION_COUNT (sizeof(PERMISSIONS) / sizeof(PERMISSIONS[0]))

typedef struct {
    uint8_t tag;
    uint8_t len_a;
    uint8_t len_b;
} asp_row;

static const asp_row ASP[] = {
#define X(tag, a, b) { (tag), (a), (b) },
    URDOS_SEMS_ASP_ROWS(X)
#undef X
};
#define ASP_COUNT (sizeof(ASP) / sizeof(ASP[0]))

typedef struct {
    uint8_t reference;
    uint8_t sems;
} curve_row;

static const curve_row CURVES[] = {
#define X(reference, name, sems) { (reference), (sems) },
    URDOS_SEMS_CURVE_ROWS(X)
#undef X
};

uint8_t urdos_sems_curve(uint8_t reference)
{
    size_t i;

    for (i = 0u; i < sizeof(CURVES) / sizeof(CURVES[0]); i++) {
        if (CURVES[i].reference == reference && CURVES[i].sems != 0u) {
            return (uint8_t)(reference == 0x00u ? URDOS_RSP_CURVE_P256 : URDOS_RSP_CURVE_BRAINPOOL_P256R1);
        }
    }
    return (uint8_t)URDOS_RSP_CURVE_NONE;
}

/* 'C9' (Table 4-6): '82', '83', '87', each once, of the lengths the table gives. */
static bool asp_mask_read(const uint8_t *value, size_t len)
{
    urdos_der_item item;
    size_t at = 0u;
    unsigned seen = 0u;
    urdos_der_in_status st;

    while ((st = urdos_der_in_next(value, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        size_t i;

        for (i = 0u; i < ASP_COUNT && gp_tag(ASP[i].tag) != item.tag; i++) {
        }
        if (i == ASP_COUNT || (seen & (1u << i)) != 0u || (item.length != ASP[i].len_a && item.length != ASP[i].len_b)) {
            return false;
        }
        seen |= 1u << i;
    }
    return st == URDOS_DER_IN_END;
}

/* '53' (Table 4-2): its members in any order, '48' once and mandatory, the others once unless the table has "0-N". */
static bool permissions_read(const uint8_t *value, size_t len)
{
    urdos_der_item item;
    size_t at = 0u;
    unsigned seen = 0u;
    urdos_der_in_status st;

    while ((st = urdos_der_in_next(value, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        size_t i;

        for (i = 0u; i < PERMISSION_COUNT && gp_tag(PERMISSIONS[i].tag) != item.tag; i++) {
        }
        if (i == PERMISSION_COUNT || (!PERMISSIONS[i].many && (seen & (1u << i)) != 0u) || item.length < PERMISSIONS[i].min ||
            item.length > PERMISSIONS[i].max) {
            return false;
        }
        /* 'C5' and 'C6': "1,3"; not two. */
        if ((PERMISSIONS[i].tag == 0xC5u || PERMISSIONS[i].tag == 0xC6u) && item.length == 2u) {
            return false;
        }
        if (PERMISSIONS[i].tag == 0xC9u && !asp_mask_read(item.value, item.length)) {
            return false;
        }
        seen |= 1u << i;
    }
    return st == URDOS_DER_IN_END && (seen & 1u) != 0u;
}

/* '7F49': '86' of 65 with '04' first, then '8F' of one or two octets when present (Table 4-2's order). */
static urdos_sems_cert_verdict public_key_read(const uint8_t *value, size_t len, urdos_sems_cert *cert)
{
    urdos_der_item item;
    size_t at = 0u;
    bool point = false;
    bool type = false;
    urdos_der_in_status st;

    cert->curve_reference = URDOS_SEMS_CURVE_DEFAULT;
    while ((st = urdos_der_in_next(value, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        if (item.tag == gp_tag(TAG_POINT) && !point && !type) {
            if (item.length != URDOS_SEMS_POINT_LEN || item.value[0] != UNCOMPRESSED) {
                return URDOS_SEMS_CERT_KEY_FORMAT;
            }
            cert->point = item.value;
            point = true;
        } else if (item.tag == gp_tag(TAG_KEY_TYPE) && point && !type) {
            if (item.length == 0u || item.length > 2u) {
                return URDOS_SEMS_CERT_MEMBER_LENGTH;
            }
            /* A reference of two octets ('80 00' and up) is RFU, proprietary or local: no curve of clause 4.6.3.1. */
            if (item.length != 1u || urdos_sems_curve(item.value[0]) == (uint8_t)URDOS_RSP_CURVE_NONE) {
                return URDOS_SEMS_CERT_CURVE;
            }
            cert->curve_reference = item.value[0];
            type = true;
        } else {
            return URDOS_SEMS_CERT_ORDER;
        }
    }
    if (st != URDOS_DER_IN_END) {
        return URDOS_SEMS_CERT_NOT_7F21;
    }
    return point ? URDOS_SEMS_CERT_OK : URDOS_SEMS_CERT_MISSING;
}

urdos_sems_cert_verdict urdos_sems_cert_read(const uint8_t *data, size_t len, urdos_sems_cert *cert)
{
    urdos_der_item outer;
    urdos_der_item item;
    size_t at = 0u;
    size_t in = 0u;
    unsigned order = 0u;
    unsigned seen = 0u;
    unsigned i;
    urdos_der_in_status st;

    memset(cert, 0, sizeof(*cert));
    if (data == NULL || urdos_der_in_next(data, len, &at, &outer) != URDOS_DER_IN_ITEM || outer.tag != gp_tag(TAG_CERTIFICATE) || at != len) {
        return URDOS_SEMS_CERT_NOT_7F21;
    }
    /* Clause 4.5.2: "a maximum length of 512 bytes ... The SEMS Application may reject the transmission of longer certificates". */
    if (outer.length > URDOS_SEMS_CERT_MAX) {
        return URDOS_SEMS_CERT_TOO_LONG;
    }
    cert->whole = data;
    cert->whole_len = len;
    while ((st = urdos_der_in_next(outer.value, outer.length, &in, &item)) == URDOS_DER_IN_ITEM) {
        /* Clause 6.2.5.1: "The tag order of CERT.SP.AUT is incorrect. The order of tags is shown in Table 4-2." */
        for (i = order; i < (unsigned)URDOS_SEMS_MEMBER_COUNT && gp_tag(MEMBERS[i].tag) != item.tag; i++) {
        }
        if (i == (unsigned)URDOS_SEMS_MEMBER_COUNT) {
            return URDOS_SEMS_CERT_ORDER;
        }
        if (item.length < MEMBERS[i].min || item.length > MEMBERS[i].max) {
            return URDOS_SEMS_CERT_MEMBER_LENGTH;
        }
        seen |= 1u << i;
        order = i + 1u;
        switch ((urdos_sems_cert_member)i) {
        case URDOS_SEMS_MEMBER_SERIAL:
            cert->serial = item.value;
            break;
        case URDOS_SEMS_MEMBER_CA_ID:
            cert->ca_id = item.value;
            break;
        case URDOS_SEMS_MEMBER_HOLDER:
            cert->holder = item.value;
            break;
        case URDOS_SEMS_MEMBER_KEY_USAGE:
            if (item.value[0] != USAGE_SIGNATURE) {
                return URDOS_SEMS_CERT_USAGE;
            }
            break;
        case URDOS_SEMS_MEMBER_KEY_ID:
            cert->key_id = item.value;
            break;
        case URDOS_SEMS_MEMBER_PERMISSIONS:
            if (!permissions_read(item.value, item.length)) {
                return URDOS_SEMS_CERT_PERMISSIONS;
            }
            cert->permissions = item.value;
            cert->permissions_len = item.length;
            break;
        case URDOS_SEMS_MEMBER_SIGNATURE:
            cert->signature = item.value;
            cert->signed_head = outer.value;
            cert->signed_head_len = (size_t)(item.whole - outer.value);
            break;
        case URDOS_SEMS_MEMBER_PUBLIC_KEY: {
            urdos_sems_cert_verdict v = public_key_read(item.value, item.length, cert);

            if (v != URDOS_SEMS_CERT_OK) {
                return v;
            }
            cert->public_key = item.whole;
            cert->public_key_len = item.whole_length;
            break;
        }
        default:
            /* '5F25' and '5F24' are read for their place and length only (the card has no date to hold them to). */
            break;
        }
    }
    if (st != URDOS_DER_IN_END) {
        return URDOS_SEMS_CERT_NOT_7F21;
    }
    for (i = 0u; i < (unsigned)URDOS_SEMS_MEMBER_COUNT; i++) {
        if (MEMBERS[i].mandatory && (seen & (1u << i)) == 0u) {
            return URDOS_SEMS_CERT_MISSING;
        }
    }
    return URDOS_SEMS_CERT_OK;
}

urdos_sems_cert_verdict urdos_sems_cert_verify(const urdos_sems_cert *cert, uint8_t curve, const uint8_t point[URDOS_SEMS_POINT_LEN])
{
    urdos_rsp_public_key key;
    urdos_rsp_verdict v;

    if (cert->signature == NULL || cert->public_key == NULL || curve == (uint8_t)URDOS_RSP_CURVE_NONE) {
        return URDOS_SEMS_CERT_SIGNATURE;
    }
    key.curve = curve;
    memcpy(key.point, point, URDOS_SEMS_POINT_LEN);
    v = urdos_rsp_signature_verify(&key, cert->signed_head, cert->signed_head_len, cert->public_key, cert->public_key_len, cert->signature,
                                   URDOS_SEMS_SIGNATURE_LEN);
    if (v == URDOS_RSP_OK) {
        return URDOS_SEMS_CERT_OK;
    }
    return v == URDOS_RSP_NOT_CHECKED ? URDOS_SEMS_CERT_NOT_CHECKED : URDOS_SEMS_CERT_SIGNATURE;
}

urdos_sw urdos_sems_cert_sw(urdos_sems_cert_verdict verdict)
{
    switch (verdict) {
    case URDOS_SEMS_CERT_OK:
        return URDOS_SW_OK;
    case URDOS_SEMS_CERT_SIGNATURE:
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    case URDOS_SEMS_CERT_NOT_CHECKED:
        return URDOS_SW_TECHNICAL_PROBLEM;
    default:
        return URDOS_SW_INCORRECT_DATA;
    }
}

/* ---- the rights ---- */

/* The members of one '53' with `tag`, one after the other: false at the end. */
static bool next_member(const uint8_t *value, size_t len, size_t *at, uint16_t tag, urdos_der_item *item)
{
    while (urdos_der_in_next(value, len, at, item) == URDOS_DER_IN_ITEM) {
        if (item->tag == gp_tag(tag)) {
            return true;
        }
    }
    return false;
}

static bool member(const uint8_t *value, size_t len, uint16_t tag, urdos_der_item *item)
{
    size_t at = 0u;

    return next_member(value, len, &at, tag, item);
}

uint16_t urdos_sems_right_limit(const urdos_sems_rights *r, urdos_sems_right right)
{
    uint16_t lowest = 0xFFFFu;
    uint8_t i;
    bool any = false;

    for (i = 0u; i < r->count && i < URDOS_SEMS_CHAIN_MAX; i++) {
        urdos_der_item item;

        if (member(r->value[i], r->len[i], 0x48u, &item)) {
            uint16_t v = (uint16_t)(((uint16_t)item.value[2u * (unsigned)right] << 8) | item.value[2u * (unsigned)right + 1u]);

            lowest = (v < lowest) ? v : lowest;
            any = true;
        }
    }
    return any ? lowest : 0u;
}

bool urdos_sems_right_allows(const urdos_sems_rights *r, urdos_sems_right right, uint16_t already)
{
    /*
     * Clause 4.4: the SD, ELF and Application rights are each "not applicable if the same certificate allows the
     * instantiation of an AMSD"; clause 7.9.2: "If the CERT.SP.AUT certificate holder is not allowed to create at least
     * one SD with Authorized Management privilege, the instantiation ... shall be rejected if ... the maximum number".
     */
    if (right != URDOS_SEMS_RIGHT_AMSD && urdos_sems_right_limit(r, URDOS_SEMS_RIGHT_AMSD) > 0u) {
        return true;
    }
    return already < urdos_sems_right_limit(r, right);
}

void urdos_sems_allowed_privileges(const urdos_sems_rights *r, bool sd, uint8_t out[3])
{
    static const uint8_t C5[3] = URDOS_SEMS_C5_DEFAULT;
    static const uint8_t C6[3] = URDOS_SEMS_C6_DEFAULT;
    uint8_t i;
    uint8_t k;

    memset(out, 0xFF, 3u);
    for (i = 0u; i < r->count && i < URDOS_SEMS_CHAIN_MAX; i++) {
        urdos_der_item item;
        uint8_t these[3];

        if (member(r->value[i], r->len[i], sd ? 0xC5u : 0xC6u, &item)) {
            /* GPCS v2.4 clause 11.1.2: one octet is the first of the three, the others zero. */
            memset(these, 0, sizeof(these));
            memcpy(these, item.value, item.length);
        } else {
            memcpy(these, sd ? C5 : C6, 3u);
        }
        for (k = 0u; k < 3u; k++) {
            out[k] = (uint8_t)(out[k] & these[k]);
        }
    }
    if (r->count == 0u) {
        memset(out, 0, 3u);
    }
}

bool urdos_sems_privileges_allowed(const urdos_sems_rights *r, bool sd, const uint8_t *privileges, size_t len)
{
    uint8_t allowed[3];
    uint8_t asked[3] = { 0u, 0u, 0u };
    uint8_t k;

    if (privileges == NULL || (len != 1u && len != 3u)) {
        return false;
    }
    memcpy(asked, privileges, len);
    urdos_sems_allowed_privileges(r, sd, allowed);
    for (k = 0u; k < 3u; k++) {
        if ((asked[k] & (uint8_t)~allowed[k]) != 0u) {
            return false;
        }
    }
    return true;
}

uint8_t urdos_sems_privileges(const urdos_sems_rights *r)
{
    uint8_t bits = URDOS_SEMS_PRIV_CA_SEMS | URDOS_SEMS_PRIV_PROVIDER;
    uint8_t i;

    for (i = 0u; i < r->count && i < URDOS_SEMS_CHAIN_MAX; i++) {
        urdos_der_item item;

        bits = member(r->value[i], r->len[i], 0x4Cu, &item) ? (uint8_t)(bits & item.value[0]) : 0u;
    }
    /* Table 4-5: b8 to b4 and b1 are RFU and grant nothing. */
    return r->count == 0u ? 0u : (uint8_t)(bits & (uint8_t)~URDOS_SEMS_PRIV_RFU);
}

/* The member `tag` ('4B' or '4D': an octet, then an AID) of one '53' that names `aid`. */
static bool aid_member(const uint8_t *value, size_t len, uint16_t tag, const uint8_t *aid, size_t aid_len, uint8_t *first)
{
    urdos_der_item item;
    size_t at = 0u;

    while (next_member(value, len, &at, tag, &item)) {
        if (item.length == aid_len + 1u && memcmp(&item.value[1], aid, aid_len) == 0) {
            *first = item.value[0];
            return true;
        }
    }
    return false;
}

bool urdos_sems_license(const urdos_sems_rights *r, const uint8_t *aid, size_t aid_len, uint8_t *count)
{
    uint8_t lowest = 0xFFu;
    uint8_t i;

    if (r->count == 0u || aid == NULL || aid_len < AID_MIN || aid_len > AID_MAX) {
        return false;
    }
    for (i = 0u; i < r->count && i < URDOS_SEMS_CHAIN_MAX; i++) {
        uint8_t n;

        if (!aid_member(r->value[i], r->len[i], 0x4Bu, aid, aid_len, &n)) {
            return false;
        }
        lowest = (n < lowest) ? n : lowest;
    }
    *count = lowest;
    return true;
}

uint8_t urdos_sems_policy(const urdos_sems_rights *r, const uint8_t *aid, size_t aid_len)
{
    uint8_t bits = (uint8_t)~URDOS_SEMS_POLICY_RFU;
    uint8_t i;

    if (r->count == 0u || aid == NULL || aid_len < AID_MIN || aid_len > AID_MAX) {
        return 0u;
    }
    for (i = 0u; i < r->count && i < URDOS_SEMS_CHAIN_MAX; i++) {
        uint8_t policy;

        if (!aid_member(r->value[i], r->len[i], 0x4Du, aid, aid_len, &policy)) {
            return 0u;
        }
        bits = (uint8_t)(bits & policy);
    }
    return (uint8_t)(bits & (uint8_t)~URDOS_SEMS_POLICY_RFU);
}

bool urdos_sems_asp_bit(const uint8_t *mask, size_t mask_len, const uint8_t *asp, size_t asp_len)
{
    size_t k;

    if (mask == NULL || asp == NULL || (mask_len != 4u && mask_len != 8u) || (asp_len != 1u && asp_len != 2u) ||
        (asp_len == 2u && mask_len != 8u)) {
        return false;
    }
    for (k = 0u; k < asp_len; k++) {
        /* The octet of the ASP: the last is the lowest; its word of the mask the last four octets for the lowest. */
        uint8_t value = asp[asp_len - 1u - k];
        unsigned position = (unsigned)(value >> 3);
        const uint8_t *word = &mask[mask_len - 4u - 4u * k];
        uint32_t bits = ((uint32_t)word[0] << 24) | ((uint32_t)word[1] << 16) | ((uint32_t)word[2] << 8) | word[3];

        if ((bits & (1u << position)) == 0u) {
            return false;
        }
    }
    return true;
}

bool urdos_sems_asp_allowed(const urdos_sems_rights *r, const uint8_t *asp, size_t asp_len)
{
    uint8_t i;
    size_t a;

    for (i = 0u; i < r->count && i < URDOS_SEMS_CHAIN_MAX; i++) {
        urdos_der_item c9;

        /* Page 35: "If tag 'C9' is not present, no restrictions apply to the Application Specific Parameters". */
        if (!member(r->value[i], r->len[i], 0xC9u, &c9)) {
            continue;
        }
        for (a = 0u; a < ASP_COUNT; a++) {
            urdos_der_item mask;
            urdos_der_item given;

            if (!member(c9.value, c9.length, ASP[a].tag, &mask) || asp == NULL || !member(asp, asp_len, ASP[a].tag, &given)) {
                continue;
            }
            if (!urdos_sems_asp_bit(mask.value, mask.length, given.value, given.length)) {
                return false;
            }
        }
    }
    return true;
}

bool urdos_sems_kdf(const uint8_t *shared, size_t shared_len, uint8_t key[URDOS_SEMS_AES_LEN])
{
    uint8_t digest[URDOS_SHA256_LEN];
    bool ok;

    /*
     * Clause 4.6.3.5: "the KDF returns the most significant 128 bits of the applied Hashing algorithm SHA-256"; clause
     * 7.11.1: "the 128 most significant bits of SHA-256 applied on the ECDH result" (no counter, no OtherInfo).
     */
    ok = urdos_sha256(shared, shared_len, digest);
    if (ok) {
        memcpy(key, digest, URDOS_SEMS_AES_LEN);
    }
    urdos_wipe(digest, sizeof(digest));
    return ok;
}
