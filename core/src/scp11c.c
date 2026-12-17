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
 * UrdOS: the commands an SCP11c session lets through (A102); see scp11c.h. GP Amendment F
 * v1.2 clause 4.6, Annex B.1, B.2 (Tables B-2 and B-3); GPCS v2.4 Tables 11-41 to 11-47
 * for where INSTALL names its AIDs and privileges, Table 11-89 for STORE DATA's P1.
 */
#include "scp11c.h"

#include <string.h>

#include "urdos/der_out.h"
#include "urdos/package.h"

#define TAG_REGISTRY URDOS_DER_TAG(URDOS_DER_PRIVATE | 0x20u, 3u)       /* 'E3' */
#define TAG_SYSTEM URDOS_DER_TAG(URDOS_DER_PRIVATE | 0x20u, 15u)        /* 'EF' */
#define TAG_INSTALL_PREFIX URDOS_DER_TAG(URDOS_DER_CONTEXT, 10u)        /* '8A' (in 'E3') */
#define TAG_PRIVILEGES URDOS_DER_TAG(URDOS_DER_PRIVATE, 5u)             /* 'C5' (in 'E3') */
#define TAG_DGIS URDOS_DER_TAG(URDOS_DER_CONTEXT, 11u)                  /* '8B' (in 'EF') */
#define TAG_TAGS URDOS_DER_TAG(URDOS_DER_CONTEXT, 12u)                  /* '8C' (in 'EF') */
#define TAG_COMMANDS URDOS_DER_TAG(URDOS_DER_CONTEXT, 13u)              /* '8D' (in 'EF') */
#define TAG_DELETE_PREFIX URDOS_DER_TAG(URDOS_DER_CONTEXT, 14u)         /* '8E' (in 'EF') */
#define TAG_UPGRADE_PREFIX URDOS_DER_TAG(URDOS_DER_CONTEXT, 15u)        /* '8F' (in 'EF') */
#define TAG_AID URDOS_DER_TAG(0x40u, 15u)                                /* '4F' */

#define INS_DELETE 0xE4u
#define INS_GET_DATA 0xCAu
#define INS_GET_DATA_ODD 0xCBu
#define INS_GET_STATUS 0xF2u
#define INS_INSTALL 0xE6u
#define INS_LOAD 0xE8u
#define INS_MANAGE_ELF_UPGRADE 0xEAu
#define INS_PUT_KEY 0xD8u
#define INS_SET_STATUS 0xF0u
#define INS_STORE_DATA 0xE2u
#define INS_PERFORM_TRANSACTION 0x12u

/* INSTALL P1 (GPCS v2.4 Table 11-41): b2 for load, b3 for install, b4 for make selectable, b5 to b7 the other roles. */
#define P1_FOR_LOAD 0x02u
#define P1_ROLES 0x7Eu
#define P1_PRIVILEGED (0x04u | 0x08u | 0x40u) /* install, make selectable, registry update: Table B-3 "Only privileges listed in tag 'C5'" */
/* DELETE P2 (Table B-6): b6 self-deletion (B.5); b7, a root domain with its applications (B.6), is held to '8E' alone. */
#define P2_SELF 0x20u
/* STORE DATA P1 (GPCS v2.4 Table 11-89): b5 b4 '01' DGI, '10' BER-TLV. */
#define P1_FORMAT_MASK 0x18u
#define P1_FORMAT_DGI 0x08u
#define P1_FORMAT_TLV 0x10u
#define DGI_LONG 0xFFu

#define AID_MIN 5u
#define AID_MAX 16u

/* Whether a template's members walk as BER-TLV to the end. */
static bool walks(const uint8_t *data, size_t len)
{
    urdos_der_item item;
    size_t at = 0u;
    urdos_der_in_status s;

    while ((s = urdos_der_in_next(data, len, &at, &item)) == URDOS_DER_IN_ITEM) {
    }
    return s == URDOS_DER_IN_END;
}

bool urdos_scp11c_authorizations_valid(const uint8_t *bf20, size_t len)
{
    urdos_der_item item;
    size_t at = 0u;
    urdos_der_in_status s;

    if (bf20 == NULL || len > URDOS_SCP11C_AUTHORIZATIONS_MAX) {
        return false;
    }
    while ((s = urdos_der_in_next(bf20, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        /* "Security Domains shall ignore unknown tags within tags 'E3' and 'EF'": the templates' members are BER-TLV. */
        if ((item.tag == TAG_REGISTRY || item.tag == TAG_SYSTEM) && !walks(item.value, item.length)) {
            return false;
        }
    }
    return s == URDOS_DER_IN_END;
}

/* The members `tag` of the template `outer` of 'BF20', each handed to `each` until it says true. */
typedef bool member_test(const uint8_t *value, size_t len, const void *arg);

static bool any_member(const uint8_t *bf20, size_t bf20_len, urdos_der_tag outer, urdos_der_tag tag, member_test *each, const void *arg,
                       bool *present)
{
    urdos_der_item t;
    urdos_der_item m;
    size_t at = 0u;

    while (urdos_der_in_next(bf20, bf20_len, &at, &t) == URDOS_DER_IN_ITEM) {
        size_t in = 0u;

        if (t.tag != outer) {
            continue;
        }
        while (urdos_der_in_next(t.value, t.length, &in, &m) == URDOS_DER_IN_ITEM) {
            if (m.tag != tag) {
                continue;
            }
            if (present != NULL) {
                *present = true;
            }
            if (each != NULL && each(m.value, m.length, arg)) {
                return true;
            }
        }
    }
    return false;
}

typedef struct {
    const uint8_t *aid;
    size_t len;
} aid_arg;

/* "Only items with an AID matching these prefix bytes (i.e. partial AID matching)": the prefix of 5 to 16 octets. */
static bool prefix_matches(const uint8_t *value, size_t len, const void *arg)
{
    const aid_arg *a = (const aid_arg *)arg;

    return len >= AID_MIN && len <= AID_MAX && len <= a->len && memcmp(value, a->aid, len) == 0;
}

static bool aid_allowed(const uint8_t *bf20, size_t bf20_len, urdos_der_tag outer, urdos_der_tag tag, const uint8_t *aid, size_t len)
{
    aid_arg a;

    if (aid == NULL || len < AID_MIN || len > AID_MAX) {
        return false;
    }
    a.aid = aid;
    a.len = len;
    return any_member(bf20, bf20_len, outer, tag, prefix_matches, &a, NULL);
}

static bool present(const uint8_t *bf20, size_t bf20_len, urdos_der_tag outer, urdos_der_tag tag)
{
    bool seen = false;

    (void)any_member(bf20, bf20_len, outer, tag, NULL, NULL, &seen);
    return seen;
}

/* The privileges of 'C5' (three octets) holding every bit of `priv` (one or three octets, GPCS v2.4 clause 11.1.2). */
static bool privileges_within(const uint8_t *value, size_t len, const void *arg)
{
    const uint8_t *priv = (const uint8_t *)arg;
    unsigned i;

    if (len != 3u) {
        return false;
    }
    for (i = 0u; i < 3u; i++) {
        if ((priv[i] & (uint8_t)~value[i]) != 0u) {
            return false;
        }
    }
    return true;
}

/* The `index`th (from 0) length-value field of INSTALL's data, its length on one octet (the AID and privilege fields). */
static bool install_field(const uint8_t *data, size_t len, unsigned index, const uint8_t **value, size_t *value_len)
{
    size_t at = 0u;
    unsigned i;

    for (i = 0u; i <= index; i++) {
        if (at >= len || data[at] > len - at - 1u) {
            return false;
        }
        *value = &data[at + 1u];
        *value_len = data[at];
        at += 1u + data[at];
    }
    return true;
}

/*
 * Table B-3, INSTALL: '8A' present and the item's AID matching one of them: the Load File AID for [for load] (Table
 * 11-42), the Application (or Executable Load File) AID of the third field for the other roles (Tables 11-43 to 11-47; a
 * [for registry update] without one names the domain of its first field); the privileges of [for install], [for make
 * selectable] and [for registry update] within 'C5' when 'C5' is there.
 */
static bool install_allowed(const uint8_t *bf20, size_t bf20_len, uint8_t p1, const uint8_t *data, size_t len)
{
    const uint8_t *v = NULL;
    size_t n = 0u;
    uint8_t roles = (uint8_t)(p1 & P1_ROLES);

    if (!present(bf20, bf20_len, TAG_REGISTRY, TAG_INSTALL_PREFIX) || roles == 0u) {
        return false;
    }
    if ((roles & P1_FOR_LOAD) != 0u &&
        (!install_field(data, len, 0u, &v, &n) || !aid_allowed(bf20, bf20_len, TAG_REGISTRY, TAG_INSTALL_PREFIX, v, n))) {
        return false;
    }
    if ((roles & (uint8_t)~P1_FOR_LOAD) != 0u) {
        if (!install_field(data, len, 2u, &v, &n)) {
            return false;
        }
        if (n == 0u && !install_field(data, len, 0u, &v, &n)) {
            return false;
        }
        if (!aid_allowed(bf20, bf20_len, TAG_REGISTRY, TAG_INSTALL_PREFIX, v, n)) {
            return false;
        }
    }
    if ((roles & P1_PRIVILEGED) != 0u && present(bf20, bf20_len, TAG_REGISTRY, TAG_PRIVILEGES)) {
        uint8_t priv[3] = { 0u, 0u, 0u };

        if (!install_field(data, len, 3u, &v, &n) || (n != 0u && n != 1u && n != 3u)) {
            return false;
        }
        memcpy(priv, v, n);
        if (n != 0u && !any_member(bf20, bf20_len, TAG_REGISTRY, TAG_PRIVILEGES, privileges_within, priv, NULL)) {
            return false;
        }
    }
    return true;
}

/*
 * Table B-3, DELETE: '8E' present and every '4F' of the data matching one. Cumulative DELETE (P2 b7, B.6) the same, the
 * Global Delete privilege then the handler's check (core/src/sd_delete.c, GPCS v2.4 clause 9.5.4); self-deletion (P2 b6,
 * B.5) is not built: "only possible if ... the Security Domain has been created via SCP11c", which the card
 * does not record.
 */
static bool delete_allowed(const uint8_t *bf20, size_t bf20_len, uint8_t p2, const uint8_t *data, size_t len)
{
    urdos_der_item item;
    size_t at = 0u;
    bool named = false;
    urdos_der_in_status s;

    if ((p2 & P2_SELF) != 0u) {
        return false;
    }
    while ((s = urdos_der_in_next(data, len, &at, &item)) == URDOS_DER_IN_ITEM) {
        if (item.tag == TAG_AID) {
            if (!aid_allowed(bf20, bf20_len, TAG_SYSTEM, TAG_DELETE_PREFIX, item.value, item.length)) {
                return false;
            }
            named = true;
        }
    }
    return s == URDOS_DER_IN_END && named;
}

/* Table B-3, MANAGE ELF UPGRADE: '8F' present and the Executable Load File's '4F' matching one. */
static bool upgrade_allowed(const uint8_t *bf20, size_t bf20_len, const uint8_t *data, size_t len)
{
    urdos_der_item item;
    size_t at = 0u;

    while (urdos_der_in_next(data, len, &at, &item) == URDOS_DER_IN_ITEM) {
        if (item.tag == TAG_AID) {
            return aid_allowed(bf20, bf20_len, TAG_SYSTEM, TAG_UPGRADE_PREFIX, item.value, item.length);
        }
    }
    return false;
}

typedef struct {
    const uint8_t *id;
    size_t len;
    bool tlv;
} id_arg;

/* One '8B' (two-octet DGIs one after the other) or '8C' (BER tags one after the other) holding the identifier. */
static bool listed(const uint8_t *value, size_t len, const void *arg)
{
    const id_arg *a = (const id_arg *)arg;
    size_t at = 0u;

    while (at < len) {
        size_t n = 2u;

        if (a->tlv) {
            /* A tag's octets: the first, then while the low five bits are '1F' every octet with b8 set and one more. */
            n = 1u;
            if ((value[at] & 0x1Fu) == 0x1Fu) {
                while (at + n < len && (value[at + n] & 0x80u) != 0u) {
                    n++;
                }
                n++;
            }
        }
        if (n > len - at) {
            return false;
        }
        if (n == a->len && memcmp(&value[at], a->id, n) == 0) {
            return true;
        }
        at += n;
    }
    return false;
}

/*
 * Table B-3, STORE DATA: "Only tags/DGIs listed in tag '8B' resp. '8C' shall be accepted": every object whose head is in
 * the command (a value that began in an earlier command is no object of this one, and a block that does not begin
 * with a head is refused).
 */
static bool store_allowed(const uint8_t *bf20, size_t bf20_len, uint8_t p1, const uint8_t *data, size_t len)
{
    uint8_t format = (uint8_t)(p1 & P1_FORMAT_MASK);
    bool tlv = format == P1_FORMAT_TLV;
    size_t at = 0u;

    if ((format != P1_FORMAT_DGI && !tlv) || !present(bf20, bf20_len, TAG_SYSTEM, tlv ? TAG_TAGS : TAG_DGIS)) {
        return false;
    }
    while (at < len) {
        id_arg a;
        size_t value_len;
        size_t head;

        if (tlv) {
            urdos_der_tag tag = 0u;
            uint32_t length = 0u;
            size_t lo;

            head = urdos_der_in_head(&data[at], len - at, &tag, &length);
            if (head == 0u) {
                return false;
            }
            lo = (length < 0x80u) ? 1u : (length < 0x100u) ? 2u : (length < 0x10000u) ? 3u : 4u;
            a.len = head - lo;
            value_len = length;
        } else {
            if (len - at < 3u) {
                return false;
            }
            a.len = 2u;
            head = 3u;
            value_len = data[at + 2u];
            if (data[at + 2u] == DGI_LONG) {
                if (len - at < 5u) {
                    return false;
                }
                head = 5u;
                value_len = ((size_t)data[at + 3u] << 8) | data[at + 4u];
            }
        }
        a.id = &data[at];
        a.tlv = tlv;
        if (!any_member(bf20, bf20_len, TAG_SYSTEM, tlv ? TAG_TAGS : TAG_DGIS, listed, &a, NULL)) {
            return false;
        }
        /* A value that ends in a later command: its head was checked, the rest is its own. */
        if (value_len >= len - at - head) {
            break;
        }
        at += head + value_len;
    }
    return true;
}

/*
 * '8D': CLA and INS pairs; the CLA compared without its logical channel and secure messaging bits (GPCS v2.4 Tables 11-11
 * and 11-12, pages 161 and 162: b2 b1 and b4 b3 of the first interindustry class, b4 to b1 and b6 of the further one).
 */
static uint8_t plain_class(uint8_t cla)
{
    return ((cla & 0x40u) != 0u) ? (uint8_t)(cla & (uint8_t)~0x2Fu) : (uint8_t)(cla & (uint8_t)~0x0Fu);
}

static bool pair_listed(const uint8_t *value, size_t len, const void *arg)
{
    const uint8_t *pair = (const uint8_t *)arg;
    size_t at;

    if ((len % 2u) != 0u) {
        return false;
    }
    for (at = 0u; at < len; at += 2u) {
        if (plain_class(value[at]) == pair[0] && value[at + 1u] == pair[1]) {
            return true;
        }
    }
    return false;
}

bool urdos_scp11c_allows(bool authenticated, const uint8_t *bf20, size_t bf20_len, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                         const uint8_t *data, size_t len)
{
    uint8_t pair[2];

    /* Clause 4.6: "The usage of PUT KEY and SET STATUS shall not be allowed", at either level (Annex B.2). */
    if (ins == INS_PUT_KEY || ins == INS_SET_STATUS) {
        return false;
    }
    /* Annex B.3, B.4: the session's own command. */
    if (ins == INS_PERFORM_TRANSACTION) {
        return true;
    }
    /* Annex B.1: AUTHENTICATED, "commands shall be accepted as described in [GPCS] Table 11-2" (the handlers' rules). */
    if (authenticated) {
        return true;
    }
    if (bf20 == NULL) {
        bf20_len = 0u;
    }
    if (data == NULL) {
        len = 0u;
    }
    switch (ins) {
    case INS_GET_DATA:
    case INS_GET_DATA_ODD:
        return true;
    case INS_GET_STATUS:
        return false;
    case INS_INSTALL:
        return install_allowed(bf20, bf20_len, p1, data, len);
    case INS_LOAD:
        /* The Load File's AID was held to '8A' by its INSTALL [for load]. */
        return present(bf20, bf20_len, TAG_REGISTRY, TAG_INSTALL_PREFIX);
    case INS_DELETE:
        return delete_allowed(bf20, bf20_len, p2, data, len);
    case INS_MANAGE_ELF_UPGRADE:
        return upgrade_allowed(bf20, bf20_len, data, len);
    case INS_STORE_DATA:
        return store_allowed(bf20, bf20_len, p1, data, len);
    default:
        break;
    }
    /* "All other commands: Not allowed, unless specified by tag '8D'". */
    pair[0] = plain_class(cla);
    pair[1] = ins;
    return any_member(bf20, bf20_len, TAG_SYSTEM, TAG_COMMANDS, pair_listed, pair, NULL);
}
