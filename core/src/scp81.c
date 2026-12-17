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
 * UrdOS: Remote Application Management over HTTP, GP Amendment B v1.2 (urdos/scp81.h): the parameters of an
 * Administration Session and their completion (clauses 3.7, 3.8, 3.11, 3.12), and the session itself as a toolkit
 * application (clauses 3.3 to 3.6, 3.10; Annexes B and C).
 *
 * One session at a time and one trigger held behind it (clause 3.3.1: "The number of Administration Sessions that may be
 * buffered in this way is out of scope"). Each turn of the toolkit runtime issues at most one proactive command; between
 * two commands the TLS client and the HTTP layer run in bounded slices. A remote APDU format string runs as a command
 * session of TS 102 226 v19 through core/src/rfm.c, in a transaction of its own (the turn comes after its command's commit).
 */
#include <string.h>

#include "internal.h"
#include "sd_key.h"
#include "urdos/bip.h"
#include "urdos/cat.h"
#include "urdos/crypto.h"
#include "urdos/ctlv.h"
#include "urdos/mask.h"
#include "urdos/rfm.h"
#include "urdos/scp03.h"
#include "urdos/scp81.h"
#include "urdos/scp82.h"
#include "urdos/scws.h"
#include "urdos/sd.h"
#include "urdos/toolkit.h"
#include "urdos/wipe.h"

#define CR 0x80u
#define CHANNEL_ID(b) ((uint8_t)((b) & 0x07u))
/* TS 102 223 v18.3 clause 8.56: byte 1 b8 "link established", byte 2 '05' "link dropped". */
#define LINK_ESTABLISHED 0x80u
#define LINK_DROPPED 0x05u
/* Clause 8.59 (Other address, Data destination address): tag '3E'; '21' IPv4, '57' IPv6 (clause 8.58). */
#define TAG_ADDRESS 0x3Eu
#define IPV4 0x21u
#define IPV6 0x57u
/* RFC 1035 clause 4.2.1: UDP port 53. */
#define DNS_PORT 53u
/* The slices of TLS and HTTP one turn does at most before it yields (no command in them). */
#define SLICES 16u
/* Key types of GPCS v2.4 Table 11-16: '85' PSK TLS (clause 3.1), '88' AES. */
#define KEY_TYPE_PSK 0x85u
#define KEY_TYPE_AES 0x88u
/* The SCP81 key versions (CIC v2.1 Table 4-1, urdos/sd.h): '40' to '4F'. */
#define SCP81_KVN_FIRST 0x40u
#define SCP81_KVN_LAST 0x4Fu
/* SEND SHORT MESSAGE (TS 102 223 v18.3 clause 9.4) and its TERMINAL PROFILE bit (byte 4 b2, clause 5.2). */
#define CMD_SEND_SHORT_MESSAGE 0x13u
#define PROFILE_SMS_BYTE 4u
#define PROFILE_SMS_BIT 2u

static urdos_scp81 *of(urdos_card *card)
{
    return &card->scp81;
}

/* ---- the tables ---- */

uint8_t urdos_scp81_suite_level(uint16_t suite)
{
#define ROW(code, name, tls, use, encrypting)                                                                                \
    if (suite == (code)) {                                                                                                   \
        return (encrypting) ? (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC | URDOS_SCP03_C_DECRYPTION                \
                                        | URDOS_SCP03_R_MAC | URDOS_SCP03_R_ENCRYPTION)                                       \
                            : (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC | URDOS_SCP03_R_MAC);                    \
    }
    URDOS_SCP81_SUITE_TABLE(ROW)
#undef ROW
    return 0u;
}

bool urdos_scp81_suite_built(uint16_t suite)
{
#define ROW(code, name, tls, use, encrypting) \
    if (suite == (code)) {                   \
        return (use) == URDOS_SCP81_SUITE_BUILT; \
    }
    URDOS_SCP81_SUITE_TABLE(ROW)
#undef ROW
    return false;
}

/* ---- the parameter TLVs ---- */

/* A BER-TLV of one-octet tag and a length of 1 to 3 octets (Tables 3-3 to 3-21: "Length 1, 2, or 3"). */
typedef struct {
    uint8_t tag;
    const uint8_t *value;
    uint16_t len;
} tlv;

static bool tlv_next(const uint8_t *data, uint16_t len, uint16_t *at, tlv *out)
{
    uint16_t n;
    uint16_t head;

    if (*at >= len || (unsigned)(len - *at) < 2u) {
        return false;
    }
    out->tag = data[*at];
    /* A tag of two octets (b5 to b1 all set) is none of the tables' rows. */
    if ((out->tag & 0x1Fu) == 0x1Fu) {
        return false;
    }
    n = data[*at + 1u];
    head = 2u;
    if (n == 0x81u) {
        if ((unsigned)(len - *at) < 3u) {
            return false;
        }
        n = data[*at + 2u];
        head = 3u;
    } else if (n == 0x82u) {
        if ((unsigned)(len - *at) < 4u) {
            return false;
        }
        n = (uint16_t)(((unsigned)data[*at + 2u] << 8) | data[*at + 3u]);
        head = 4u;
    } else if (n > 0x7Fu) {
        return false;
    }
    if ((unsigned)(len - *at - head) < n) {
        return false;
    }
    out->value = &data[*at + head];
    out->len = n;
    *at = (uint16_t)(*at + head + n);
    return true;
}

/* The value of the one `tag` of a run of TLVs; false for none. A run that does not read has none. */
static bool find(const uint8_t *data, uint16_t len, uint8_t tag, tlv *out)
{
    uint16_t at = 0u;
    tlv t;

    while (tlv_next(data, len, &at, &t)) {
        if (t.tag == tag) {
            *out = t;
            return true;
        }
    }
    return false;
}

/* Whether a run of TLVs reads whole, each tag at most once and one of `tags`. */
static bool run_sound(const uint8_t *data, uint16_t len, const uint8_t *tags, uint8_t count)
{
    uint16_t at = 0u;
    uint32_t seen = 0u;
    tlv t;

    while (at < len) {
        uint8_t i;
        bool known = false;

        if (!tlv_next(data, len, &at, &t)) {
            return false;
        }
        for (i = 0u; i < count; i++) {
            if (tags[i] == t.tag) {
                if ((seen & (1u << i)) != 0u) {
                    return false;
                }
                seen |= 1u << i;
                known = true;
            }
        }
        if (!known) {
            return false;
        }
    }
    return true;
}

/* The fixed size of a row of URDOS_SCP81_PARAMETER_TABLE, 0 for "1-n" (or a tag of no row under that parent). */
static uint8_t fixed_size(uint8_t parent, uint8_t tag)
{
#define ROW(t, p, name, size)            \
    if (parent == (p) && tag == (t)) {   \
        return (size);                   \
    }
    URDOS_SCP81_PARAMETER_TABLE(ROW)
#undef ROW
    return 0u;
}

static bool sizes_hold(uint8_t parent, const uint8_t *data, uint16_t len)
{
    uint16_t at = 0u;
    tlv t;

    while (tlv_next(data, len, &at, &t)) {
        uint8_t size = fixed_size(parent, t.tag);

        if (size != 0u && t.len != size && t.len != 0u) {
            return false;
        }
    }
    return true;
}

static const uint8_t session_tags[] = { 0x84u, 0x85u, 0xA5u, 0x86u, 0x89u, 0x8Au, 0x8Bu };
static const uint8_t trigger_session_tags[] = { 0x84u, 0x85u, 0xA5u, 0x86u, 0x89u };
/* And 'AC', the CoAP Administration URI of SCP82 (GP Amendment M v1.0 clause 3.7, Table 3-6). */
static const uint8_t post_tags[] = { 0x8Au, 0x8Bu, 0x8Cu, URDOS_SCP82_TAG_URI };
static const uint8_t dns_tags[] = { 0xD0u, 0xD1u, 0xD2u, 0xD6u, 0xF7u, 0xF9u, 0xFAu, 0xFBu, 0xFCu };
static const uint8_t trigger_tags[] = { 0x83u, 0xB3u };
static const uint8_t trigger_dns_tags[] = { 0xD6u, 0xFAu };

/* '89' of Table 3-6 (Amendment B's with 'AC'), its 'AC' of '8C' then '8D' TLVs (urdos_scp82_uri_sound). */
static bool post_sound(const uint8_t *data, uint16_t len)
{
    tlv uri;

    return run_sound(data, len, post_tags, (uint8_t)sizeof(post_tags)) &&
           (!find(data, len, URDOS_SCP82_TAG_URI, &uri) || urdos_scp82_uri_sound(uri.value, uri.len));
}

/* The COMPREHENSION-TLVs of '84' or 'FA' (Tables 3-5 and 3-21): a run that reads to its end. */
static bool objects_sound(const uint8_t *data, uint16_t len)
{
    uint16_t at = 0u;
    urdos_ctlv item;
    urdos_ctlv_status status;

    do {
        status = urdos_ctlv_next(data, len, &at, &item);
    } while (status == URDOS_CTLV_OK);
    return status == URDOS_CTLV_END;
}

/* '85' of Table 3-6: PSK Identity of 1 to n octets, then Key version and Key identifier, two octets, then the SHA Type. */
static bool security_sound(const uint8_t *v, uint16_t len)
{
    uint16_t at;

    if (len < 1u || v[0] == 0u || 1u + v[0] + 1u > len) {
        return false;
    }
    at = (uint16_t)(1u + v[0]);
    if (v[at] != 2u || (unsigned)(len - at) < 3u) {
        return false;
    }
    at = (uint16_t)(at + 3u);
    return len - at == 0u || len - at == 1u;
}

/* 'A5' (clause 3.8.2): one or more '85'. */
static bool extended_sound(const uint8_t *v, uint16_t len)
{
    uint16_t at = 0u;
    tlv t;
    bool any = false;

    while (at < len) {
        if (!tlv_next(v, len, &at, &t) || t.tag != 0x85u || !security_sound(t.value, t.len)) {
            return false;
        }
        any = true;
    }
    return any;
}

/* '86', '8A' (RAS IP), 'D1', 'D2': Retry counter (2), Retry waiting delay (the Timer Value TLV, 5), for '86' then the report. */
static bool retry_sound(const uint8_t *v, uint16_t len, bool report)
{
    uint32_t seconds;

    if (len < 7u || (!report && len != 7u)) {
        return false;
    }
    return urdos_scp81_timer_seconds(&v[2], &seconds);
}

urdos_scp81_check urdos_scp81_check_stored(uint8_t tag, const uint8_t *value, uint16_t len)
{
    tlv t;

    if (tag == 0x85u || tag == 0xA5u) {
        /* Table 3-4: the domain's own '8A' and '8B' stand beside '89', whose '8A' to '8C' are inside it. */
        if (!run_sound(value, len, session_tags, (uint8_t)sizeof(session_tags)) || !sizes_hold(0x85u, value, len)) {
            return URDOS_SCP81_MALFORMED;
        }
        if (find(value, len, 0x85u, &t) && find(value, len, 0xA5u, &t)) {
            return URDOS_SCP81_BOTH_SECURITY;
        }
        if ((find(value, len, 0x84u, &t) && t.len != 0u && !objects_sound(t.value, t.len))
            || (find(value, len, 0x85u, &t) && t.len != 0u && !security_sound(t.value, t.len))
            || (find(value, len, 0xA5u, &t) && t.len != 0u && !extended_sound(t.value, t.len))
            || (find(value, len, 0x86u, &t) && t.len != 0u && !retry_sound(t.value, t.len, true))
            || (find(value, len, 0x89u, &t) && !post_sound(t.value, t.len))
            || (find(value, len, 0x8Au, &t) && t.len != 0u && !retry_sound(t.value, t.len, false))) {
            return URDOS_SCP81_MALFORMED;
        }
        if (find(value, len, 0x8Bu, &t) && t.len != 0u) {
            uint32_t seconds;

            if (!urdos_scp81_timer_seconds(t.value, &seconds)) {
                return URDOS_SCP81_MALFORMED;
            }
        }
        return URDOS_SCP81_TAKEN;
    }
    if (tag == 0xF4u || tag == 0xF5u) {
        urdos_scp81_ip_list list;

        if (!run_sound(value, len, dns_tags, (uint8_t)sizeof(dns_tags)) || !sizes_hold(0xF4u, value, len)) {
            return URDOS_SCP81_MALFORMED;
        }
        /* Clause 3.11: "Sub-tags 'F7' and 'FB' may be present only if sub-tag 'D6' is present" (a whole set, 'F4'). */
        if (tag == 0xF4u && !find(value, len, 0xD6u, &t) && (find(value, len, 0xF7u, &t) || find(value, len, 0xFBu, &t))) {
            return URDOS_SCP81_MALFORMED;
        }
        if ((find(value, len, 0xD0u, &t) && t.len == 1u && t.value[0] > 1u)
            || (find(value, len, 0xD1u, &t) && t.len != 0u && !retry_sound(t.value, t.len, false))
            || (find(value, len, 0xD2u, &t) && t.len != 0u && !retry_sound(t.value, t.len, false))
            || (find(value, len, 0xFAu, &t) && !objects_sound(t.value, t.len))) {
            return URDOS_SCP81_MALFORMED;
        }
        if ((find(value, len, 0xF7u, &t) && !urdos_scp81_ip_list_read(t.value, t.len, &list))
            || (find(value, len, 0xF9u, &t) && !urdos_scp81_ip_list_read(t.value, t.len, &list))
            || (find(value, len, 0xFBu, &t) && !urdos_scp81_ip_list_read(t.value, t.len, &list))
            || (find(value, len, 0xFCu, &t) && !urdos_scp81_ip_list_read(t.value, t.len, &list))) {
            return URDOS_SCP81_MALFORMED;
        }
        return URDOS_SCP81_TAKEN;
    }
    return URDOS_SCP81_MALFORMED;
}

/* A TLV's head: the tag and the length in its fewest octets (ISO/IEC 8825-1). */
static bool put_tlv(uint8_t *out, uint16_t cap, uint16_t *at, uint8_t tag, const uint8_t *value, uint16_t len)
{
    uint16_t head = (len < 0x80u) ? 2u : ((len <= 0xFFu) ? 3u : 4u);

    if ((uint32_t)*at + head + len > cap) {
        return false;
    }
    out[(*at)++] = tag;
    if (head == 3u) {
        out[(*at)++] = 0x81u;
    } else if (head == 4u) {
        out[(*at)++] = 0x82u;
        out[(*at)++] = (uint8_t)(len >> 8);
    }
    out[(*at)++] = (uint8_t)len;
    if (len > 0u) {
        memmove(&out[*at], value, len);
    }
    *at = (uint16_t)(*at + len);
    return true;
}

bool urdos_scp81_update_stored(const uint8_t *stored, uint16_t stored_len, const uint8_t *update, uint16_t update_len, uint8_t *out,
                               uint16_t cap, uint16_t *out_len)
{
    uint16_t at = 0u;
    uint16_t n = 0u;
    tlv t;
    tlv u;

    /* The stored sub-TLVs the update does not name stay, in their order; then each sub-TLV of the update with a value. */
    while (tlv_next(stored, stored_len, &at, &t)) {
        if (!find(update, update_len, t.tag, &u) && !put_tlv(out, cap, &n, t.tag, t.value, t.len)) {
            return false;
        }
    }
    if (at != stored_len) {
        return false;
    }
    at = 0u;
    while (tlv_next(update, update_len, &at, &u)) {
        if (u.len != 0u && !put_tlv(out, cap, &n, u.tag, u.value, u.len)) {
            return false;
        }
    }
    if (at != update_len) {
        return false;
    }
    *out_len = n;
    return true;
}

bool urdos_scp81_get_one(uint8_t wrapper, const uint8_t *stored, uint16_t stored_len, uint8_t tag, uint8_t *out, uint16_t cap,
                         uint16_t *out_len)
{
    uint8_t inner[URDOS_SCP81_STORED_MAX];
    uint16_t n = 0u;
    tlv t;

    /* Clause 3.8: "The response ... shall contain tag 'A5' encapsulating only the TLV corresponding to the requested ...". */
    if (!find(stored, stored_len, tag, &t) || !put_tlv(inner, sizeof(inner), &n, t.tag, t.value, t.len)) {
        return false;
    }
    *out_len = 0u;
    return put_tlv(out, cap, out_len, wrapper, inner, n);
}

/* ---- the values ---- */

bool urdos_scp81_options_update_allowed(uint8_t old_i, uint8_t new_i)
{
    uint8_t versions = (uint8_t)(new_i & 0x0Fu);
    uint8_t before = (uint8_t)(old_i & 0x0Fu);
    unsigned lowest_new = 0u;
    unsigned lowest_old = 0u;
    unsigned highest_new = 0u;
    unsigned highest_old = 0u;
    unsigned bit;

    /* "The update shall be rejected if ... the specified implementation options are not supported by the card implementation." */
    if (versions == 0u || (new_i & (uint8_t)~URDOS_SCP81_I_SUPPORTED) != 0u) {
        return false;
    }
    for (bit = 1u; bit <= 4u; bit++) {
        if ((versions & (1u << (bit - 1u))) != 0u) {
            highest_new = bit;
            if (lowest_new == 0u) {
                lowest_new = bit;
            }
        }
        if ((before & (1u << (bit - 1u))) != 0u) {
            highest_old = bit;
            if (lowest_old == 0u) {
                lowest_old = bit;
            }
        }
    }
    /* Clause 3.2.2: neither the lowest nor the highest TLS version lower than in the previous value. */
    return lowest_old == 0u || (lowest_new >= lowest_old && highest_new >= highest_old);
}

bool urdos_scp81_timer_seconds(const uint8_t value[5], uint32_t *seconds)
{
    unsigned part[3];
    unsigned i;

    /* Clause 8.38: tag '25' (or '25' with the comprehension required flag), length '03', hour, minute and second. */
    if ((value[0] & 0x7Fu) != 0x25u || value[1] != 3u) {
        return false;
    }
    for (i = 0u; i < 3u; i++) {
        uint8_t low = (uint8_t)(value[2u + i] & 0x0Fu);
        uint8_t high = (uint8_t)(value[2u + i] >> 4);

        /* TS 23.040 clause 9.2.3.11: semi-octets, the first digit in the low half. */
        if (low > 9u || high > 9u) {
            return false;
        }
        part[i] = low * 10u + high;
    }
    if (part[1] > 59u || part[2] > 59u) {
        return false;
    }
    *seconds = part[0] * 3600u + part[1] * 60u + part[2];
    return true;
}

bool urdos_scp81_ip_list_read(const uint8_t *value, uint16_t len, urdos_scp81_ip_list *list)
{
    uint16_t at = 0u;

    memset(list, 0, sizeof(*list));
    /* Table 3-20: '3E 05 21 xx xx xx xx' for IPv4, '3E 11 57 xx ... xx' for IPv6; tag 'BE' as well. */
    while (at < len) {
        uint8_t n;

        if ((unsigned)(len - at) < 2u || (value[at] & 0x7Fu) != TAG_ADDRESS) {
            return false;
        }
        n = value[at + 1u];
        if ((unsigned)(len - at - 2u) < n || n < 1u) {
            return false;
        }
        if (!((value[at + 2u] == IPV4 && n == 5u) || (value[at + 2u] == IPV6 && n == 17u)) || list->count >= URDOS_SCP81_IP_MAX) {
            return false;
        }
        list->ip[list->count].type = value[at + 2u];
        memcpy(list->ip[list->count].octets, &value[at + 3u], (size_t)n - 1u);
        list->count++;
        at = (uint16_t)(at + 2u + n);
    }
    return true;
}

bool urdos_scp81_kcv(uint8_t algorithm, const uint8_t *key, size_t len, uint8_t kcv[3])
{
    uint8_t digest[32];
    bool ok = false;

    if (algorithm == 0x10u) {
        /*
         * "the three (3) most significant bytes of the SHA-1 digest of the key value" (clauses 3.9.1,
         * 3.9.2): urdos_sha1 (core/src/crypto_hash.c), SHA-1 being built in the card's RSA library only.
         */
        ok = urdos_sha1(key, len, digest);
        if (ok) {
            memcpy(kcv, digest, 3u);
        }
    } else if (algorithm == 0x11u) {
        /* TMP-KEY of the 16 most significant octets of SHA-256; its KCV as GPCS v2.4 clause B.8 has it for AES: 16 octets '01' enciphered, the 3 highest-order octets kept. */
        uint8_t block[URDOS_AES_BLOCK];

        if (urdos_sha256(key, len, digest)) {
            memset(block, 0x01u, sizeof(block));
            ok = urdos_aes_cbc(digest, 16u, false, block, sizeof(block), block);
            if (ok) {
                memcpy(kcv, block, 3u);
            }
        }
        urdos_wipe(block, sizeof(block));
    }
    urdos_wipe(digest, sizeof(digest));
    return ok;
}

/* ---- the completion of clause 3.7 ---- */

/* What a domain stores, read and held to its table; none when it does not read (clause 3.12 then names the default). */
static bool stored_of(const urdos_card *card, uint8_t domain, uint8_t tag, uint8_t *out, uint16_t *len)
{
    *len = 0u;
    if (urdos_scp81_stored == NULL || urdos_scp81_stored->parameters == NULL
        || !urdos_scp81_stored->parameters(card, domain, tag, out, URDOS_SCP81_STORED_MAX, len) || *len > URDOS_SCP81_STORED_MAX
        || urdos_scp81_check_stored(tag, out, *len) != URDOS_SCP81_TAKEN) {
        *len = 0u;
        return false;
    }
    return true;
}

/*
 * The four stored values a completion reads, in the session's HTTP buffers (no session runs while parameters are made:
 * a trigger that comes during one waits as it came, urdos_scp81_trigger).
 */
typedef struct {
    const uint8_t *trigger;   /* the trigger's '83' value */
    uint16_t trigger_len;
    const uint8_t *dns;       /* the trigger's 'B3' value */
    uint16_t dns_len;
    uint8_t *sd;
    uint16_t sd_len;
    uint8_t *isd;
    uint16_t isd_len;
    uint8_t *sd_dns;
    uint16_t sd_dns_len;
    uint8_t *isd_dns;
    uint16_t isd_dns_len;
} sources;

_Static_assert(sizeof(((urdos_scp81 *)0)->in) >= 2u * URDOS_SCP81_STORED_MAX, "two stored values fit the input buffer");
_Static_assert(!URDOS_TK_OWNER_IS_ENTRY(URDOS_SCP81_OWNER), "the session's owner is no Toolkit applet's entry");
_Static_assert(sizeof(((urdos_scp81 *)0)->tx) >= 2u * URDOS_SCP81_STORED_MAX, "two stored values fit the output buffer");

/* The first of the trigger, the domain and the ISD that has `tag` (a value of length 0 is a removed one: not there). */
static bool complete(const uint8_t *a, uint16_t a_len, const uint8_t *b, uint16_t b_len, const uint8_t *c, uint16_t c_len, uint8_t tag,
                     tlv *out)
{
    if (a != NULL && find(a, a_len, tag, out) && out->len != 0u) {
        return true;
    }
    if (b != NULL && find(b, b_len, tag, out) && out->len != 0u) {
        return true;
    }
    return c != NULL && find(c, c_len, tag, out) && out->len != 0u;
}

/* The same inside '89' of each source. */
static bool complete_post(const sources *s, uint8_t tag, tlv *out)
{
    tlv p;
    const uint8_t *v[3] = { NULL, NULL, NULL };
    uint16_t l[3] = { 0u, 0u, 0u };

    if (s->trigger != NULL && find(s->trigger, s->trigger_len, 0x89u, &p)) {
        v[0] = p.value;
        l[0] = p.len;
    }
    if (find(s->sd, s->sd_len, 0x89u, &p)) {
        v[1] = p.value;
        l[1] = p.len;
    }
    if (find(s->isd, s->isd_len, 0x89u, &p)) {
        v[2] = p.value;
        l[2] = p.len;
    }
    return complete(v[0], l[0], v[1], l[1], v[2], l[2], tag, out);
}

/*
 * The COMPREHENSION-TLVs of '84' (or 'FA'), object by object ("These completion rules apply to all TLV-encoded parameters and
 * sub-parameters"): the trigger's, then each object of the domain's and the ISD's whose tag none before has. False when they
 * do not fit the card's room.
 */
static bool complete_objects(const uint8_t *const values[3], const uint16_t lens[3], uint8_t *out, uint8_t *out_len, bool *has_address)
{
    uint16_t n = 0u;
    unsigned src;

    *has_address = false;
    for (src = 0u; src < 3u; src++) {
        uint16_t at = 0u;
        uint16_t before = 0u;
        urdos_ctlv item;

        while (values[src] != NULL && urdos_ctlv_next(values[src], lens[src], &at, &item) == URDOS_CTLV_OK) {
            uint16_t i = 0u;
            bool there = false;
            urdos_ctlv mine;

            while (urdos_ctlv_next(out, n, &i, &mine) == URDOS_CTLV_OK) {
                there = there || (mine.tag == item.tag && mine.three_byte == item.three_byte);
            }
            if (!there) {
                /* The whole object as it came, from its tag to the end of its value. */
                if ((unsigned)n + (unsigned)(at - before) > URDOS_SCP81_OBJECTS_MAX) {
                    return false;
                }
                memcpy(&out[n], &values[src][before], (size_t)(at - before));
                n = (uint16_t)(n + (at - before));
                if (!item.three_byte && item.tag == TAG_ADDRESS) {
                    *has_address = true;
                }
            }
            before = at;
        }
    }
    *out_len = (uint8_t)n;
    return true;
}

static void retry_of(const tlv *t, urdos_scp81_retry *r)
{
    r->set = true;
    r->counter = (uint16_t)(((unsigned)t->value[0] << 8) | t->value[1]);
    (void)urdos_scp81_timer_seconds(&t->value[2], &r->seconds);
}

static urdos_scp81_check security_of(const tlv *t, urdos_scp81_params *p)
{
    tlv first;
    const uint8_t *v = t->value;
    uint16_t len = t->len;
    uint8_t id_len;

    if (t->tag == 0xA5u) {
        /* "only the first occurrence of Security Parameters TLV (under Extended Security Parameters TLV) shall be used". */
        if (!find(t->value, t->len, 0x85u, &first)) {
            return URDOS_SCP81_MALFORMED;
        }
        v = first.value;
        len = first.len;
    }
    if (!security_sound(v, len)) {
        return URDOS_SCP81_MALFORMED;
    }
    id_len = v[0];
    if (id_len > URDOS_SCP81_IDENTITY_MAX) {
        return URDOS_SCP81_TOO_LONG;
    }
    p->identity_len = id_len;
    memcpy(p->identity, &v[1], id_len);
    p->kvn = v[1u + id_len + 1u];
    p->kid = v[1u + id_len + 2u];
    p->sha_type = (len == 1u + id_len + 4u) ? v[len - 1u] : 0u;
    return URDOS_SCP81_TAKEN;
}

static bool text_of(const tlv *t, char *out, uint8_t cap, uint8_t *len)
{
    if (t->len > cap) {
        return false;
    }
    memcpy(out, t->value, t->len);
    *len = (uint8_t)t->len;
    return true;
}

static bool list_of(const sources *s, uint8_t tag, bool trigger_fqdn_differs, urdos_scp81_ip_list *list)
{
    tlv t;

    memset(list, 0, sizeof(*list));
    /*
     * 'F7' and 'FB' belong to the domain's 'D6' (clause 3.11): with another FQDN in the trigger they are not the session's.
     * The others ('F9', 'FC') are the domain's whatever the FQDN.
     */
    if ((tag == 0xF7u || tag == 0xFBu) && trigger_fqdn_differs) {
        return true;
    }
    if (complete(s->sd_dns, s->sd_dns_len, s->isd_dns, s->isd_dns_len, NULL, 0u, tag, &t)) {
        return urdos_scp81_ip_list_read(t.value, t.len, list);
    }
    return true;
}

/*
 * The domain that makes the session has SCP81, and the PSK TLS key the parameters name. SCP82 for a session of
 * CoAP, a DTLS version of its "i" the card has (GP Amendment M v1.0 Table 3-2), and the same key: clause 3.1
 * keeps Amendment B's key set ("Key type '85' Pre-shared Key for Transport Layer Security (TLS or DTLS)").
 */
static bool has_key(const urdos_card *card, uint8_t domain, uint8_t kvn, uint8_t kid, bool coap)
{
    uint8_t type = 0u;
    uint8_t len = 0u;
    uint8_t key[URDOS_SCP81_PSK_MAX];
    uint8_t i = 0u;
    bool ok;

    if (kvn < SCP81_KVN_FIRST || kvn > SCP81_KVN_LAST || urdos_scp81_stored == NULL || urdos_scp81_stored->key == NULL) {
        return false;
    }
    if (coap ? (urdos_scp82_stored == NULL || urdos_scp82_stored->options == NULL || !urdos_scp82_stored->options(card, domain, &i) || (i & URDOS_SCP82_I_SUPPORTED) == 0u)
             : (urdos_scp81_stored->options == NULL || !urdos_scp81_stored->options(card, domain, &i) || (i & URDOS_SCP81_I_SUPPORTED) == 0u)) {
        return false;
    }
    ok = urdos_scp81_stored->key(card, domain, kvn, kid, &type, key, sizeof(key), &len) && type == KEY_TYPE_PSK && len != 0u;
    urdos_wipe(key, sizeof(key));
    return ok;
}

/* The form of a triggering message (Table 3-3), its '83' and 'B3' into s. */
static urdos_scp81_check trigger_form(const uint8_t *message, uint16_t len, sources *s)
{
    uint16_t at = 0u;
    tlv top;
    tlv t;
    tlv sec;

    /* Table 3-3: one '81' and nothing after it. */
    if (!tlv_next(message, len, &at, &top) || top.tag != 0x81u || at != len
        || !run_sound(top.value, top.len, trigger_tags, (uint8_t)sizeof(trigger_tags))) {
        return URDOS_SCP81_MALFORMED;
    }
    if (find(top.value, top.len, 0x83u, &t)) {
        if (!run_sound(t.value, t.len, trigger_session_tags, (uint8_t)sizeof(trigger_session_tags)) || !sizes_hold(0x83u, t.value, t.len)) {
            return URDOS_SCP81_MALFORMED;
        }
        s->trigger = t.value;
        s->trigger_len = t.len;
        if (find(t.value, t.len, 0x85u, &sec) && find(t.value, t.len, 0xA5u, &sec)) {
            return URDOS_SCP81_BOTH_SECURITY;
        }
        if ((find(t.value, t.len, 0x84u, &sec) && !objects_sound(sec.value, sec.len))
            || (find(t.value, t.len, 0x86u, &sec) && !retry_sound(sec.value, sec.len, true))
            || (find(t.value, t.len, 0x89u, &sec) && !post_sound(sec.value, sec.len))) {
            return URDOS_SCP81_MALFORMED;
        }
    }
    if (find(top.value, top.len, 0xB3u, &t)) {
        if (!run_sound(t.value, t.len, trigger_dns_tags, (uint8_t)sizeof(trigger_dns_tags))
            || (find(t.value, t.len, 0xFAu, &sec) && !objects_sound(sec.value, sec.len))) {
            return URDOS_SCP81_MALFORMED;
        }
        s->dns = t.value;
        s->dns_len = t.len;
    }
    return URDOS_SCP81_TAKEN;
}

urdos_scp81_check urdos_scp81_check_trigger(const uint8_t *message, uint16_t len)
{
    sources s;

    memset(&s, 0, sizeof(s));
    return (message == NULL) ? URDOS_SCP81_MALFORMED : trigger_form(message, len, &s);
}

urdos_scp81_check urdos_scp81_params_of(urdos_card *card, uint8_t domain, const uint8_t *message, uint16_t len,
                                        urdos_scp81_params *out)
{
    sources s;
    tlv t;
    tlv sec;
    const uint8_t *values[3];
    uint16_t lens[3];
    urdos_scp81_check check;
    bool differs = false;

    memset(out, 0, sizeof(*out));
    memset(&s, 0, sizeof(s));
    s.sd = card->scp81.in;
    s.isd = &card->scp81.in[URDOS_SCP81_STORED_MAX];
    s.sd_dns = card->scp81.tx;
    s.isd_dns = &card->scp81.tx[URDOS_SCP81_STORED_MAX];
    out->domain = domain;
    check = trigger_form(message, len, &s);
    if (check != URDOS_SCP81_TAKEN) {
        return check;
    }
    (void)stored_of(card, domain, 0x85u, s.sd, &s.sd_len);
    (void)stored_of(card, domain, 0xF4u, s.sd_dns, &s.sd_dns_len);
    /*
     * The ISD's: the profile's MNO-SD (domain 0), which is the ISD to the network. A domain of the
     * platform's file system (the ISD-R, associated with itself: SGP.22 v2.7 clause 2.4.3) has none above
     * it and no profile's parameters complete its own: the trigger's, its own, then clause 3.12's defaults.
     */
    if (domain != 0u && !URDOS_SCP81_DOMAIN_ON_PLATFORM(domain)) {
        (void)stored_of(card, 0u, 0x85u, s.isd, &s.isd_len);
        (void)stored_of(card, 0u, 0xF4u, s.isd_dns, &s.isd_dns_len);
    }
    /* '84', object by object. */
    values[0] = (s.trigger != NULL && find(s.trigger, s.trigger_len, 0x84u, &t)) ? t.value : NULL;
    lens[0] = values[0] != NULL ? t.len : 0u;
    values[1] = find(s.sd, s.sd_len, 0x84u, &t) ? t.value : NULL;
    lens[1] = values[1] != NULL ? t.len : 0u;
    values[2] = find(s.isd, s.isd_len, 0x84u, &t) ? t.value : NULL;
    lens[2] = values[2] != NULL ? t.len : 0u;
    if (!complete_objects(values, lens, out->ras, &out->ras_len, &out->has_ras_ip)) {
        return URDOS_SCP81_TOO_LONG;
    }
    {
        /*
         * GP Amendment M v1.0 clause 3.7, "The UICC/terminal interface transport level parameter in the RAS
         * Connection Parameters TLV (tag '84') shall specify "UDP, UICC in client mode, remote connection"": the
         * session of parameters whose completed '84' names UDP is SCP82's (TS 102 223 v18.3 clause 8.59, '01').
         */
        uint16_t at = 0u;
        urdos_ctlv item;

        while (urdos_ctlv_next(out->ras, out->ras_len, &at, &item) == URDOS_CTLV_OK) {
            if (!item.three_byte && item.tag == URDOS_CAT_TAG_TRANSPORT_LEVEL && item.len >= 1u) {
                out->coap = item.value[0] == URDOS_CAT_TRANSPORT_UDP_CLIENT_REMOTE;
            }
        }
    }
    /* '85' or 'A5': the trigger's, else either of the domain's, else of the ISD's (clause 3.7). */
    if (!(s.trigger != NULL && (find(s.trigger, s.trigger_len, 0x85u, &sec) || find(s.trigger, s.trigger_len, 0xA5u, &sec)))
        && !(find(s.sd, s.sd_len, 0x85u, &sec) || find(s.sd, s.sd_len, 0xA5u, &sec))
        && !(find(s.isd, s.isd_len, 0x85u, &sec) || find(s.isd, s.isd_len, 0xA5u, &sec))) {
        return URDOS_SCP81_MISSING;
    }
    check = security_of(&sec, out);
    if (check != URDOS_SCP81_TAKEN) {
        return check;
    }
    if (complete(s.trigger, s.trigger_len, s.sd, s.sd_len, s.isd, s.isd_len, 0x86u, &t)) {
        retry_of(&t, &out->session_retry);
        out->has_report = t.len > 7u;
        if (out->has_report && t.len - 7u <= URDOS_SCP81_REPORT_MAX) {
            out->report_len = (uint8_t)(t.len - 7u);
            memcpy(out->report, &t.value[7], out->report_len);
        }
    }
    if (!complete_post(&s, 0x8Au, &t) || !text_of(&t, out->host, (uint8_t)sizeof(out->host), &out->host_len)) {
        return complete_post(&s, 0x8Au, &t) ? URDOS_SCP81_TOO_LONG : URDOS_SCP81_MISSING;
    }
    if (!complete_post(&s, 0x8Bu, &t) || !text_of(&t, out->agent, (uint8_t)sizeof(out->agent), &out->agent_len)) {
        return complete_post(&s, 0x8Bu, &t) ? URDOS_SCP81_TOO_LONG : URDOS_SCP81_MISSING;
    }
    if (out->coap) {
        /*
         * Table 3-6's 'AC' in the place of '8C', its value kept as it is (urdos/scp82.h); none
         * anywhere is the path "/" (Table 3-3, Uri-Path: "May be empty if the path is "/"").
         */
        if (complete_post(&s, URDOS_SCP82_TAG_URI, &t) && !text_of(&t, out->uri, (uint8_t)sizeof(out->uri), &out->uri_len)) {
            return URDOS_SCP81_TOO_LONG;
        }
    } else if (!complete_post(&s, 0x8Cu, &t) || !text_of(&t, out->uri, (uint8_t)sizeof(out->uri), &out->uri_len)) {
        return complete_post(&s, 0x8Cu, &t) ? URDOS_SCP81_TOO_LONG : URDOS_SCP81_MISSING;
    }
    /* The domain's own '8A' and '8B' (Table 3-4), then the ISD's; Table 3-22: no retry, no timeout. */
    if (complete(s.sd, s.sd_len, s.isd, s.isd_len, NULL, 0u, 0x8Au, &t)) {
        retry_of(&t, &out->ras_ip_retry);
    }
    if (complete(s.sd, s.sd_len, s.isd, s.isd_len, NULL, 0u, 0x8Bu, &t)) {
        out->has_timeout = urdos_scp81_timer_seconds(t.value, &out->timeout_seconds);
    }
    /* DNS Resolution Parameters (Table 3-16, the trigger's 'B3'): ignored where a RAS IP is there (clause 3.7). */
    if (complete(s.dns, s.dns_len, s.sd_dns, s.sd_dns_len, s.isd_dns, s.isd_dns_len, 0xD6u, &t)) {
        tlv own;

        if (t.len > sizeof(out->fqdn)) {
            return URDOS_SCP81_TOO_LONG;
        }
        memcpy(out->fqdn, t.value, t.len);
        out->fqdn_len = (uint8_t)t.len;
        differs = !(find(s.sd_dns, s.sd_dns_len, 0xD6u, &own) && own.len == t.len && memcmp(own.value, t.value, t.len) == 0)
                  && !(find(s.isd_dns, s.isd_dns_len, 0xD6u, &own) && own.len == t.len && memcmp(own.value, t.value, t.len) == 0);
    }
    if (complete(s.sd_dns, s.sd_dns_len, s.isd_dns, s.isd_dns_len, NULL, 0u, 0xD0u, &t)) {
        out->force_dns = t.value[0] == 1u;
    }
    if (complete(s.sd_dns, s.sd_dns_len, s.isd_dns, s.isd_dns_len, NULL, 0u, 0xD1u, &t)) {
        retry_of(&t, &out->dns_me_retry);
    }
    if (complete(s.sd_dns, s.sd_dns_len, s.isd_dns, s.isd_dns_len, NULL, 0u, 0xD2u, &t)) {
        retry_of(&t, &out->dns_ip_retry);
    }
    values[0] = (s.dns != NULL && find(s.dns, s.dns_len, 0xFAu, &t)) ? t.value : NULL;
    lens[0] = values[0] != NULL ? t.len : 0u;
    values[1] = find(s.sd_dns, s.sd_dns_len, 0xFAu, &t) ? t.value : NULL;
    lens[1] = values[1] != NULL ? t.len : 0u;
    values[2] = find(s.isd_dns, s.isd_dns_len, 0xFAu, &t) ? t.value : NULL;
    lens[2] = values[2] != NULL ? t.len : 0u;
    if (!complete_objects(values, lens, out->dns, &out->dns_len, &out->has_dns_ip)) {
        return URDOS_SCP81_TOO_LONG;
    }
    if (!list_of(&s, 0xF7u, differs, &out->ras_cache) || !list_of(&s, 0xF9u, differs, &out->dns_cache)
        || !list_of(&s, 0xFBu, differs, &out->ras_fallback) || !list_of(&s, 0xFCu, differs, &out->dns_fallback)) {
        return URDOS_SCP81_MALFORMED;
    }
    /* A RAS IP, or a RAS FQDN to resolve (clause 3.3.1); neither is a parameter no one gives. */
    if (!out->has_ras_ip && out->fqdn_len == 0u) {
        return URDOS_SCP81_MISSING;
    }
    if (!has_key(card, domain, out->kvn, out->kid, out->coap)) {
        return URDOS_SCP81_NO_SCP81;
    }
    return URDOS_SCP81_TAKEN;
}

/* ---- the default store ---- */

/*
 * A domain's '85' and 'F4' as its Data Store holds them (urdos/sd.h: the objects the profile's sdPersoData and its STORE
 * DATA wrote), which holds values of up to URDOS_SD_STORE_VALUE_MAX octets; no SCP81 key set is read (the key sets of
 * urdos/sd.h have no SCP81 versions yet), and every domain has "i" '04'. A test or the port gives its own store.
 */
/* The file system of a session's domain octet (URDOS_SCP81_DOMAIN_PLATFORM), NULL when the card has none such. */
static const urdos_fs *domain_fs(const urdos_card *card, uint8_t domain)
{
    if (URDOS_SCP81_DOMAIN_ON_PLATFORM(domain)) {
        return (card->platform != NULL) ? &card->platform->fs : NULL;
    }
    return urdos_card_has_files(card) ? card->fs : NULL;
}

static bool standin_parameters(const urdos_card *card, uint8_t domain, uint8_t tag, uint8_t *out, uint16_t cap, uint16_t *len)
{
    size_t n = 0u;

    if (domain_fs(card, domain) == NULL || !urdos_sd_store_get(domain_fs(card, domain), URDOS_SCP81_DOMAIN_INDEX(domain), tag, out, cap, &n)) {
        return false;
    }
    *len = (uint16_t)n;
    return true;
}

static bool standin_key(const urdos_card *card, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t *type, uint8_t *out, uint8_t cap,
                        uint8_t *len)
{
    /*
     * Row C15: the key records of the domain's SCP81 key set ('40' to '4F', urdos/sd.h
     * records), read through urdos_sd_scp81_key: kept in the store as every key is (its
     * pages ciphered), the record wiped there after its one component is copied out.
     */
    return urdos_sd_scp81_key(card, domain, kvn, kid, type, out, cap, len);
}

static bool standin_options(const urdos_card *card, uint8_t domain, uint8_t *i)
{
    urdos_sd sd;

    if (domain_fs(card, domain) == NULL || !urdos_sd_read(domain_fs(card, domain), URDOS_SCP81_DOMAIN_INDEX(domain), &sd)) {
        return false;
    }
    /* TLS 1.2 (a domain's own "i" is the domain's record to hold). */
    *i = 0x04u;
    return true;
}

const urdos_scp81_store urdos_scp81_default_store = { standin_parameters, standin_key, standin_options };

/* The stand-in for the SCWS of sheet A117: it takes nothing. */
static bool scws_none_take(struct urdos_card *card, const urdos_scp81_response *response, const uint8_t *body, size_t body_len)
{
    (void)card;
    (void)response;
    (void)body;
    (void)body_len;
    return false;
}

const urdos_scp81_scws_ops urdos_scp81_scws_none = { scws_none_take };
const urdos_scp81_scws_ops *urdos_scp81_scws = &urdos_scp81_scws_none;
const urdos_scp81_store *urdos_scp81_stored = &urdos_scp81_default_store;

bool urdos_scp81_dek(const urdos_card *card, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t *data, size_t len)
{
    uint8_t key[URDOS_SCP81_PSK_MAX];
    uint8_t type = 0u;
    uint8_t key_len = 0u;
    bool ok;

    /* Clauses 3.3.2 and 3.9.3: the DEK of the SCP81 key set, "the same KVN as the PSK TLS key, and a KID incremented by one". */
    if (len == 0u || (len % URDOS_AES_BLOCK) != 0u || urdos_scp81_stored == NULL || urdos_scp81_stored->key == NULL || kid == 0xFFu) {
        return false;
    }
    ok = urdos_scp81_stored->key(card, domain, kvn, (uint8_t)(kid + 1u), &type, key, sizeof(key), &key_len) && type == KEY_TYPE_AES
         && (key_len == 16u || key_len == 24u || key_len == 32u)
         /* "AES CBC encryption with ICV set to zero"; the on-card decryption "the exact opposite". */
         && urdos_mask_aes_cbc(key, key_len, true, data, len, data); /* A424: the DEK masked */
    urdos_wipe(key, sizeof(key));
    return ok;
}

/* ---- the session ---- */


/* What follows a CLOSE CHANNEL (x->then). */
enum {
    THEN_FINISH = 1,     /* the session ends with x->ended */
    THEN_CONNECT_FAILED, /* before the first request: the RAS IP Retry Policy (clauses 3.3.1.1, 3.3.1.2) */
    THEN_SESSION_RETRY,  /* during the HTTP dialog: the Session Retry Policy (clause 3.5) */
    THEN_DNS_DONE,       /* both queries of a DNS server answered (clause 3.10.4) */
    THEN_DNS_RETRY,      /* the DNS server failed: the DNS IP Retry Policy (clause 3.10.4) */
    THEN_DNS_ASKED       /* the channel of the DNS server address request is closed: the servers it gave (clause 3.10.2) */
};

/* The connection from its start: AFTER_ATTEMPT as a waiting delay's step. */
#define AFTER_ATTEMPT 0xFFu

bool urdos_scp81_active(const urdos_card *card)
{
    return card->scp81.step != URDOS_SCP81_IDLE || card->scp81.queued || card->scp81.report_pending;
}

static void go(urdos_scp81 *x, uint8_t step)
{
    x->step = step;
}

/* The TLS client of the session: the SCWS agent's for a session an SCWS trigger started, else Amendment B's. */
static const urdos_scp81_tls_ops *tls_of(const urdos_scp81 *x)
{
    /* An SCP82 session's DTLS client (urdos/scp82.h). */
    if (x->coaps) {
        return (urdos_scp82_tls != NULL) ? &urdos_scp82_tls->base : NULL;
    }
    return x->scws_agent ? urdos_scp81_tls_scws : urdos_scp81_tls;
}

static void end_tls(urdos_scp81 *x)
{
    if (x->tls_begun && tls_of(x) != NULL) {
        tls_of(x)->end(&x->tls);
    }
    x->tls_begun = false;
    x->tls_open = false;
    urdos_wipe(x->psk, sizeof(x->psk));
}

/* The octets of an exchange gone: they may hold the keys of a script (a PUT KEY's) and what TLS worked on. */
static void wipe_exchange(urdos_scp81 *x)
{
    urdos_wipe(x->out, sizeof(x->out));
    urdos_wipe(x->rx, sizeof(x->rx));
    urdos_wipe(x->in, sizeof(x->in));
    urdos_wipe(x->tx, sizeof(x->tx));
    urdos_wipe(x->script, sizeof(x->script));
    urdos_wipe(x->response, sizeof(x->response));
    x->out_len = 0u;
    x->rx_len = 0u;
    x->in_len = 0u;
    x->tx_len = 0u;
    x->tx_at = 0u;
    x->available = 0u;
    x->data_pending = false;
    x->waiting_response = false;
    x->request_ready = false;
    /* The CoAP exchange and the datagram with them; a retransmission timer that runs is no longer the session's. */
    x->coap_begun = false;
    x->datagram_ends = false;
    x->rtx_armed = false;
    x->out_store = false;
}

static void start(urdos_card *card);
static void attempt(urdos_card *card);
static void connect_failed(urdos_card *card);
static void session_retry(urdos_card *card);
static void dns_done(urdos_card *card);
static void dns_retry(urdos_card *card);
static void dns_asked(urdos_card *card);

/*
 * The last error of the session, by layer (OMA SCWS V1.2.1 clause 14.3.2.9.8: "only the last error is
 * returned"), and its contextual message (clause 14.3.2.9.14), at most URDOS_SCWS_CONTEXT_MAX octets of it.
 */
static void note_failure(urdos_scp81 *x, uint8_t code, const uint8_t *context, size_t len)
{
    x->fail_code = code;
    x->fail_context_len = (uint8_t)((len < URDOS_SCWS_CONTEXT_MAX) ? len : URDOS_SCWS_CONTEXT_MAX);
    if (x->fail_context_len != 0u) {
        memcpy(x->fail_context, context, x->fail_context_len);
    }
}

/* An object of a TERMINAL RESPONSE or an envelope as COMPREHENSION-TLV (tag with CR, length, value) for a contextual message (D26). */
static void note_object(urdos_scp81 *x, uint8_t code, const uint8_t *objects, uint16_t len, uint8_t tag)
{
    const uint8_t *v;
    uint16_t n;
    uint8_t context[URDOS_SCWS_CONTEXT_MAX];

    if (objects == NULL || !urdos_cat_object(objects, len, tag, &v, &n) || n == 0u) {
        note_failure(x, code, NULL, 0u);
        return;
    }
    if (n > URDOS_SCWS_CONTEXT_MAX - 2u) {
        n = URDOS_SCWS_CONTEXT_MAX - 2u;
    }
    context[0] = (uint8_t)(CR | tag);
    context[1] = (uint8_t)n;
    memcpy(&context[2], v, n);
    note_failure(x, code, context, 2u + (size_t)n);
}

/* Clause 14.3.2.9.14 for error code '04': "HTTP Error code returned by the remote administration server", its three digits. */
static void note_http(urdos_scp81 *x, uint16_t status)
{
    uint8_t digits[3];

    if (status < 100u || status > 999u) {
        note_failure(x, URDOS_SCWS_FAILURE_SERVER, NULL, 0u);
        return;
    }
    digits[0] = (uint8_t)('0' + status / 100u);
    digits[1] = (uint8_t)('0' + (status / 10u) % 10u);
    digits[2] = (uint8_t)('0' + status % 10u);
    note_failure(x, URDOS_SCWS_FAILURE_SERVER, digits, 3u);
}

/*
 * OMA SCWS V1.2.1 clause 14.3.2.8: "If the administration session is abandoned (fatal error or maximum number of
 * retry attempts is reached) and if the triggering event has required a failure report (see 14.3.2.9.7) than an
 * SMS-MO SHALL be emitted"; GP Amendment B v1.2 clause 3.8.3 codes its Retry report failure the same way. The objects
 * of the SEND SHORT MESSAGE are made now, while the URI and the origin are the session's; scp81_run issues them.
 */
static void build_report(urdos_scp81 *x)
{
    uint8_t report[URDOS_SCWS_REPORT_ROOM];
    size_t n;
    size_t len = 0u;
    /* An end with no error noted (the card's own resources, no address) is reported by where the session stood. */
    uint8_t code = (x->fail_code != 0u) ? x->fail_code : (x->http_sent ? URDOS_SCWS_FAILURE_CONNECTION_LOST : URDOS_SCWS_FAILURE_ESTABLISHMENT);

    n = urdos_scws_failure_report(code, x->fail_context, x->fail_context_len, x->uri, x->uri_len, URDOS_SCWS_REPORT_ROOM, report,
                                  sizeof(report));
    if (n != 0u && urdos_scws_failure_sms(x->p.report, x->p.report_len, &x->origin, report, n, x->report_objects,
                                          sizeof(x->report_objects), &len) == URDOS_SCWS_SMS_OK) {
        x->report_len = (uint8_t)len;
        x->report_pending = true;
    }
    urdos_wipe(report, sizeof(report));
}

/*
 * A report owed to the applet that asked for a session (GPC API v1.7 HTTPReportListener: "The OPEN
 * notifies the Application when the HTTP Administration Session ends or when the retry policy is
 * exhausted"), noted here and handed over at the next free turn. With both places taken the oldest
 * goes first: at most two are owed at once (the session's end and a queued trigger refused at its
 * turn), and a free turn comes after every command of a terminal that sent its profile.
 */
static void owe_report(urdos_scp81 *x, const urdos_scp81_requester *who, uint8_t end)
{
    if (who->instance == 0u) {
        return;
    }
    if (x->reports_due >= URDOS_SCP81_REPORTS_DUE) {
        memmove(&x->report_to[0], &x->report_to[1], sizeof(x->report_to[0]) * (URDOS_SCP81_REPORTS_DUE - 1u));
        memmove(&x->report_end[0], &x->report_end[1], URDOS_SCP81_REPORTS_DUE - 1u);
        x->reports_due = URDOS_SCP81_REPORTS_DUE - 1u;
    }
    x->report_to[x->reports_due] = *who;
    x->report_end[x->reports_due] = end;
    x->reports_due++;
}

static void finish(urdos_card *card, uint8_t why)
{
    urdos_scp81 *x = of(card);

    if (why != URDOS_SCP81_END_DONE && x->p.has_report && x->p.report_len != 0u && !x->report_pending) {
        build_report(x);
    }
    end_tls(x);
    wipe_exchange(x);
    x->ended = why;
    x->step = URDOS_SCP81_IDLE;
    x->channel = 0u;
    x->target_set = false;
    /* A poll's session over, its domain waits a whole interval. */
    urdos_ras_poll_ended(card, why);
    /* The requester told at the next free turn, and the session no longer its. */
    owe_report(x, &x->requester, why);
    memset(&x->requester, 0, sizeof(x->requester));
    /* A trigger held behind it is the next session (clause 3.3.1). */
    if (x->queued) {
        uint8_t message[URDOS_SCP81_TRIGGER_MAX];
        uint8_t len = x->queued_len;
        uint8_t domain = x->queued_domain;

        memcpy(message, x->queued_message, len);
        x->queued = false;
        x->requester = x->queued_requester;
        memset(&x->queued_requester, 0, sizeof(x->queued_requester));
        if (urdos_scp81_params_of(card, domain, message, len, &x->p) == URDOS_SCP81_TAKEN) {
            start(card);
        } else {
            /* Refused when its turn came (the parameters changed meanwhile): its request is aborted. */
            owe_report(x, &x->requester, URDOS_SCP81_END_NONE);
            memset(&x->requester, 0, sizeof(x->requester));
        }
        urdos_wipe(message, sizeof(message));
    }
    urdos_toolkit_events_changed(card);
}

/* What follows a delay: the step it names, or the connection from its start. */
static void proceed(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    if (x->after_wait == AFTER_ATTEMPT) {
        attempt(card);
    } else {
        go(x, x->after_wait);
    }
}

/* A retry policy's waiting delay (Table 3-7): TIMER MANAGEMENT, then `after`; at once for a delay of 0. */
static void wait_then(urdos_card *card, uint32_t seconds, uint8_t after)
{
    urdos_scp81 *x = of(card);

    x->after_wait = after;
    x->wait_seconds = seconds;
    if (seconds == 0u) {
        proceed(card);
    } else {
        go(x, URDOS_SCP81_ARM);
    }
}

static void do_then(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    switch (x->then) {
    case THEN_CONNECT_FAILED:
        connect_failed(card);
        break;
    case THEN_SESSION_RETRY:
        session_retry(card);
        break;
    case THEN_DNS_DONE:
        dns_done(card);
        break;
    case THEN_DNS_RETRY:
        dns_retry(card);
        break;
    case THEN_DNS_ASKED:
        dns_asked(card);
        break;
    default:
        finish(card, x->ended);
        break;
    }
}

/* The channel closed (or none open), then `then`; the TLS session goes with the connection. */
static void close_then(urdos_card *card, uint8_t then, uint8_t why)
{
    urdos_scp81 *x = of(card);

    x->then = then;
    if (then == THEN_FINISH) {
        x->ended = why;
    }
    end_tls(x);
    x->rx_len = 0u;
    x->available = 0u;
    x->data_pending = false;
    x->waiting_response = false;
    if (x->channel != 0u) {
        go(x, URDOS_SCP81_CLOSE);
    } else {
        do_then(card);
    }
}

/* ---- connecting (clauses 3.3.1.1 and 3.3.1.2, Annexes B and C) ---- */

static void use_list(urdos_scp81 *x, const urdos_scp81_ip_list *list, bool fallback)
{
    x->ras = *list;
    x->ras_first = 0u;
    x->ras_at = 0u;
    x->ras_fallback = fallback;
    x->ras_ip_left = x->p.ras_ip_retry.set ? x->p.ras_ip_retry.counter : 0u;
}

static void dns_begin(urdos_card *card);

static void attempt(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    x->ras_cache_tried = false;
    x->dns_tried = false;
    x->dns_me_tried = false;
    x->dns_cache_tried = false;
    x->dns_fallback_tried = false;
    if (x->p.has_ras_ip) {
        /* Clause 3.3.1.1: the RAS IP address of the parameters, and its objects as they are. */
        memset(&x->ras, 0, sizeof(x->ras));
        x->ras.count = 1u;
        x->ras_first = 0u;
        x->ras_at = 0u;
        x->ras_fallback = false;
        x->ras_from_dns = false;
        x->ras_ip_left = x->p.ras_ip_retry.set ? x->p.ras_ip_retry.counter : 0u;
        go(x, URDOS_SCP81_OPEN);
        return;
    }
    x->ras_from_dns = true;
    dns_begin(card);
}

/*
 * Every RAS IP address tried (clause 3.3.1.2): the Fallback RAS IP List once, then the DNS Resolution when the cache went
 * first and the resolution has not run, else the Session Retry Policy, which starts again from the list resolved.
 */
static void ras_exhausted(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    if (x->ras_from_dns && !x->ras_fallback && x->p.ras_fallback.count != 0u && x->dns_tried) {
        use_list(x, &x->p.ras_fallback, true);
        go(x, URDOS_SCP81_OPEN);
        return;
    }
    if (x->ras_from_dns && !x->dns_tried) {
        /* Clause 3.10.1: "If all cached RAS IP addresses are tried unsuccessfully, the SD shall then continue the DNS Resolution". */
        dns_begin(card);
        return;
    }
    session_retry(card);
}

static void connect_failed(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    /* The same address again after its delay, up to its counter (Table 3-11), then the next one. */
    if (x->ras_ip_left != 0u) {
        x->ras_ip_left--;
        wait_then(card, x->p.ras_ip_retry.seconds, URDOS_SCP81_OPEN);
        return;
    }
    if (x->ras.count > 1u) {
        x->ras_at = (uint8_t)((x->ras_at + 1u) % x->ras.count);
        if (x->ras_at != x->ras_first) {
            x->ras_ip_left = x->p.ras_ip_retry.set ? x->p.ras_ip_retry.counter : 0u;
            go(x, URDOS_SCP81_OPEN);
            return;
        }
    }
    ras_exhausted(card);
}

static void session_retry(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    /* "The Administration Session shall be ended if the maximum number of retries ... has been reached" (clause 3.5). */
    if (x->session_left == 0u) {
        /* Clause 3.8.3: the Retry report failure, coded as OMA SCWS 13.3.2.9.7: finish() makes it. */
        finish(card, URDOS_SCP81_END_RETRIES);
        return;
    }
    x->session_left--;
    /* After a first request, the dialog resumes ("X-Admin-Resume: true", without the responses of the last string). */
    if (x->http_sent) {
        x->resume = true;
        x->has_status = false;
    }
    x->request_ready = false;
    wait_then(card, x->p.session_retry.seconds, AFTER_ATTEMPT);
}

/* ---- the DNS Resolution procedure (clause 3.10, Figures C-2 to C-4) ---- */

static void dns_failed(urdos_card *card);

static void dns_use(urdos_scp81 *x, const urdos_scp81_ip_list *list)
{
    x->dns = *list;
    x->dns_first = 0u;
    x->dns_at = 0u;
    x->dns_ip_left = x->p.dns_ip_retry.set ? x->p.dns_ip_retry.counter : 0u;
}

static void dns_from_lists(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    /* Clause 3.10.3: the DNS IP List Cache; clause 3.11.9: then the Fallback DNS IP List. */
    if (!x->dns_cache_tried && x->p.dns_cache.count != 0u) {
        x->dns_cache_tried = true;
        dns_use(x, &x->p.dns_cache);
        go(x, URDOS_SCP81_DNS_OPEN);
        return;
    }
    if (!x->dns_fallback_tried && x->p.dns_fallback.count != 0u) {
        x->dns_fallback_tried = true;
        dns_use(x, &x->p.dns_fallback);
        go(x, URDOS_SCP81_DNS_OPEN);
        return;
    }
    dns_failed(card);
}

static void dns_begin(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    /* Clause 3.10.1 with "Force DNS Resolution" not set: the cached RAS IP addresses first. */
    if (!x->p.force_dns && !x->ras_cache_tried && x->p.ras_cache.count != 0u) {
        x->ras_cache_tried = true;
        use_list(x, &x->p.ras_cache, false);
        go(x, URDOS_SCP81_OPEN);
        return;
    }
    if (x->p.fqdn_len == 0u) {
        ras_exhausted(card);
        return;
    }
    x->dns_tried = true;
    memset(&x->resolved, 0, sizeof(x->resolved));
    /* Clause 3.10.2: a DNS IP address of the DNS Connection Parameters is used alone. */
    if (x->p.has_dns_ip) {
        memset(&x->dns, 0, sizeof(x->dns));
        x->dns.count = 1u;
        x->dns_first = 0u;
        x->dns_at = 0u;
        x->dns_ip_left = x->p.dns_ip_retry.set ? x->p.dns_ip_retry.counter : 0u;
        go(x, URDOS_SCP81_DNS_OPEN);
        return;
    }
    /* "If supported by the Mobile Equipment ... the SD shall try to retrieve such a list from the ME" (byte 33 bit 1). */
    if (urdos_terminal_offers(card, 33u, 1u)) {
        x->dns_me_tried = true;
        x->dns_me_left = x->p.dns_me_retry.set ? x->p.dns_me_retry.counter : 0u;
        go(x, URDOS_SCP81_DNS_ASK);
        return;
    }
    dns_from_lists(card);
}

/* Every DNS server failed: the RAS IP List Cache (Force DNS Resolution set), else the fallback, else a session retry. */
static void dns_failed(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    if (!x->ras_cache_tried && x->p.ras_cache.count != 0u) {
        x->ras_cache_tried = true;
        use_list(x, &x->p.ras_cache, false);
        go(x, URDOS_SCP81_OPEN);
        return;
    }
    if (x->p.ras_fallback.count != 0u) {
        use_list(x, &x->p.ras_fallback, true);
        go(x, URDOS_SCP81_OPEN);
        return;
    }
    session_retry(card);
}

/* The next DNS server, cycling from the first tried, or the next list (clause 3.10.4). */
static void dns_next(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    if (x->dns.count > 1u) {
        x->dns_at = (uint8_t)((x->dns_at + 1u) % x->dns.count);
        if (x->dns_at != x->dns_first) {
            x->dns_ip_left = x->p.dns_ip_retry.set ? x->p.dns_ip_retry.counter : 0u;
            go(x, URDOS_SCP81_DNS_OPEN);
            return;
        }
    }
    dns_from_lists(card);
}

static void dns_retry(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    if (x->dns_ip_left != 0u) {
        x->dns_ip_left--;
        wait_then(card, x->p.dns_ip_retry.seconds, URDOS_SCP81_DNS_OPEN);
        return;
    }
    dns_next(card);
}

/* Both queries answered: a non-empty list is the RAS IP list, and the cache's (clause 3.10.4). */
static void dns_done(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    if (x->resolved.count == 0u) {
        dns_retry(card);
        return;
    }
    /* The cache of this session's FQDN takes the fresh list (RAM of the card session). */
    x->p.ras_cache = x->resolved;
    use_list(x, &x->resolved, false);
    x->ras_cache_tried = true;
    go(x, URDOS_SCP81_OPEN);
}

static void dns_asked(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    if (x->dns.count != 0u) {
        /* "the content of the cache shall be updated accordingly" (clause 3.10.3). */
        x->p.dns_cache = x->dns;
        x->dns_cache_tried = true;
        dns_use(x, &x->dns);
        go(x, URDOS_SCP81_DNS_OPEN);
        return;
    }
    if (x->dns_me_left != 0u) {
        x->dns_me_left--;
        wait_then(card, x->p.dns_me_retry.seconds, URDOS_SCP81_DNS_ASK);
        return;
    }
    dns_from_lists(card);
}

/* ---- the commands ---- */

/*
 * OPEN CHANNEL with the parameters' objects (Tables 3-5 and 3-21) and the address of the list
 * in turn as the Data Destination Address; for DNS the transport level UDP to port 53 (RFC 1035
 * clause 4.2.1) where the objects name none. On the proactive session as core/src/bip.c is.
 */
static bool open_channel(urdos_card *card, const uint8_t *base, uint8_t base_len, const urdos_scp81_ip *ip, bool udp)
{
    static const uint8_t qualifier = 0x01u; /* immediate link establishment, no reconnection, no background (clause 8.6) */
    uint8_t objects[URDOS_SCP81_OBJECTS_MAX + 24u];
    uint16_t n = 0u;
    uint16_t at = 0u;
    uint16_t before = 0u;
    urdos_ctlv item;
    bool transport = false;

    if (!urdos_terminal_offers(card, 12u, 1u)) {
        return false;
    }
    while (urdos_ctlv_next(base, base_len, &at, &item) == URDOS_CTLV_OK) {
        if (!(ip != NULL && !item.three_byte && item.tag == TAG_ADDRESS)) {
            memcpy(&objects[n], &base[before], (size_t)(at - before));
            n = (uint16_t)(n + (at - before));
        }
        transport = transport || (!item.three_byte && item.tag == URDOS_CAT_TAG_TRANSPORT_LEVEL);
        before = at;
    }
    if (udp && !transport) {
        const uint8_t level[3] = { URDOS_CAT_TRANSPORT_UDP_CLIENT_REMOTE, 0u, DNS_PORT };

        if (!urdos_ctlv_put(objects, sizeof(objects), &n, URDOS_CAT_TAG_TRANSPORT_LEVEL, level, sizeof(level))) {
            return false;
        }
    }
    if (ip != NULL) {
        uint8_t address[17];
        uint8_t len = (ip->type == IPV4) ? 4u : 16u;

        address[0] = ip->type;
        memcpy(&address[1], ip->octets, len);
        if (!urdos_ctlv_put(objects, sizeof(objects), &n, TAG_ADDRESS, address, (uint16_t)(1u + len))) {
            return false;
        }
    }
    return urdos_proactive_issue(card, URDOS_SCP81_OWNER, URDOS_CAT_OPEN_CHANNEL, qualifier, URDOS_CAT_DEVICE_TERMINAL, objects, n);
}

/* The card's random numbers for the TLS session, in a transaction of their own on a platform (as the IPAe's, core/src/ipae.c). */
static bool session_random(void *context, uint8_t *out, size_t len)
{
    urdos_card *card = context;
    bool seeded;
    bool ok;

    if (card->random.seeded || card->platform == NULL) {
        return urdos_card_random(card, out, len) == URDOS_SW_OK;
    }
    if (!urdos_card_own_begin(card, &seeded)) {
        return false;
    }
    ok = urdos_card_random(card, out, len) == URDOS_SW_OK;
    if (!urdos_card_own_commit(card, seeded, ok)) {
        urdos_wipe(out, len);
        return false;
    }
    return true;
}

/* The proactive command of a step; false when the profile does not offer it (the slot is free in a turn). */
static bool issue(urdos_card *card)
{
    urdos_scp81 *x = of(card);
    const uint8_t owner = URDOS_SCP81_OWNER;

    switch (x->step) {
    case URDOS_SCP81_OPEN:
        return open_channel(card, x->p.ras, x->p.ras_len, x->p.has_ras_ip ? NULL : &x->ras.ip[x->ras_at], false);
    case URDOS_SCP81_DNS_OPEN:
        return open_channel(card, x->p.dns, x->p.dns_len, x->p.has_dns_ip ? NULL : &x->dns.ip[x->dns_at], true);
    case URDOS_SCP81_DNS_ASK:
        return urdos_cat_open_channel_dns(card, owner, URDOS_SCP81_BUFFER);
    case URDOS_SCP81_SEND:
        if (x->coaps) {
            /*
             * A datagram's pieces stored in the Tx buffer, its last sent immediately: "it shall consider the data
             * presently and previously concatenated in its Tx buffer as one SDU" (TS 102 223 v18.3 clause 6.4.30).
             */
            return urdos_bip_send_data(card, owner, x->channel, !x->out_store, x->out, x->out_len, NULL);
        }
        return urdos_cat_send_data(card, owner, x->channel, x->out, x->out_len);
    case URDOS_SCP81_DNS_SEND:
        return urdos_cat_send_data(card, owner, x->channel, x->out, x->out_len);
    case URDOS_SCP81_RECEIVE:
    case URDOS_SCP81_DNS_RECEIVE: {
        uint8_t ask = (x->available == 0u || x->available > URDOS_SCP81_RECEIVE_MAX) ? (uint8_t)URDOS_SCP81_RECEIVE_MAX : x->available;

        return urdos_cat_receive_data(card, owner, x->channel, ask);
    }
    case URDOS_SCP81_CLOSE:
    case URDOS_SCP81_DNS_ASK_CLOSE:
    case URDOS_SCP81_DNS_CLOSE:
        return urdos_cat_close_channel(card, owner, x->channel);
    case URDOS_SCP81_ARM:
        return urdos_cat_timer(card, owner, 0x00u, URDOS_SCP81_TIMER_RETRY, x->wait_seconds);
    case URDOS_SCP81_TIMEOUT_ARM:
        return urdos_cat_timer(card, owner, 0x00u, URDOS_SCP81_TIMER_IDLE, x->p.timeout_seconds);
    case URDOS_SCP81_RTX_ARM:
        return urdos_cat_timer(card, owner, 0x00u, URDOS_SCP81_TIMER_RETRY, x->rtx_seconds);
    default:
        return false;
    }
}

/* ---- TLS and HTTP between the commands ---- */

/* Octets that came, handed to the TLS session as far as it takes them; true when it took some. */
static bool feed(urdos_scp81 *x)
{
    size_t taken;

    if (x->rx_len == 0u) {
        return false;
    }
    taken = tls_of(x)->put_input(&x->tls, x->rx, x->rx_len);
    if (taken > x->rx_len) {
        taken = x->rx_len;
    }
    memmove(x->rx, &x->rx[taken], x->rx_len - taken);
    x->rx_len = (uint16_t)(x->rx_len - taken);
    if (x->coaps && x->rx_len == 0u && x->datagram_ends && urdos_scp82_tls != NULL) {
        /* The datagram is all in the DTLS session, which reads it whole (urdos/tls_client.h). */
        x->datagram_ends = false;
        urdos_scp82_tls->datagram_end(&x->tls);
        return true;
    }
    return taken != 0u;
}

/* More octets from the RAS: RECEIVE DATA when the terminal has some, else the wait for Data available. */
static void need_input(urdos_scp81 *x)
{
    if (x->coaps && !x->data_pending && x->available == 0u && !x->rtx_armed && urdos_scp82_tls != NULL) {
        /*
         * DTLS's timer while the handshake waits for a flight (RFC 6347 clause 4.2.4), else CoAP's while a Confirmable
         * request waits (RFC 7252 clause 4.2), run by the terminal (TIMER MANAGEMENT), its seconds rounded up.
         */
        uint32_t ms = urdos_scp82_tls->timer(&x->tls);

        if (ms == 0u && x->coap_begun) {
            ms = urdos_coap_timer(&x->coap);
        }
        if (ms != 0u) {
            uint32_t seconds = (ms + 999u) / 1000u;

            x->rtx_seconds = (uint16_t)(seconds > 3600u ? 3600u : seconds);
            go(x, URDOS_SCP81_RTX_ARM);
            return;
        }
    }
    go(x, (x->data_pending || x->available != 0u) ? URDOS_SCP81_RECEIVE : URDOS_SCP81_WAIT);
}

static bool begin_tls(urdos_card *card)
{
    urdos_scp81 *x = of(card);
    urdos_scp81_psk psk;
    urdos_tls_hooks hooks;
    uint8_t type = 0u;
    uint8_t len = 0u;
    uint8_t i = 0u;

    memset(&hooks, 0, sizeof(hooks));
    hooks.random = session_random;
    hooks.random_context = card;
    if (urdos_scp81_stored == NULL || urdos_scp81_stored->key == NULL || tls_of(x) == NULL
        || (x->coaps ? (urdos_scp82_stored == NULL || urdos_scp82_stored->options == NULL || !urdos_scp82_stored->options(card, x->p.domain, &i))
                     : (urdos_scp81_stored->options == NULL || !urdos_scp81_stored->options(card, x->p.domain, &i)))
        || !urdos_scp81_stored->key(card, x->p.domain, x->p.kvn, x->p.kid, &type, x->psk, sizeof(x->psk), &len) || type != KEY_TYPE_PSK
        || len == 0u) {
        urdos_wipe(x->psk, sizeof(x->psk));
        return false;
    }
    memset(&psk, 0, sizeof(psk));
    psk.identity = x->p.identity;
    psk.identity_len = x->p.identity_len;
    psk.key = x->psk;
    psk.key_len = len;
    psk.versions = (uint8_t)(i & URDOS_SCP81_I_SUPPORTED);
    psk.max_fragment = 2u;
    psk.layer = &x->layer;
    if (x->coaps) {
        uint8_t start[4];

        /* GP Amendment M v1.0 Table 3-2 and clause 3.3's fragment of 512 (urdos/scp82.h). */
        psk.versions = (uint8_t)(i & URDOS_SCP82_I_SUPPORTED);
        psk.max_fragment = URDOS_SCP82_FRAGMENT_CODE;
        psk.layer = NULL;
        /* A new CoAP association with the DTLS session (RFC 7252 clause 4.4: "the initial Message ID SHOULD be randomized"). */
        if (!session_random(card, start, sizeof(start))) {
            urdos_wipe(x->psk, sizeof(x->psk));
            return false;
        }
        urdos_coap_init(&x->coap, (uint16_t)((start[0] << 8) | start[1]), (uint16_t)((start[2] << 8) | start[3]));
        urdos_coap_limit(&x->coap, (uint16_t)URDOS_SCP82_COAP_MESSAGE, URDOS_SCP82_SZX_RESPONSE);
        x->coap_begun = false;
        urdos_wipe(start, sizeof(start));
    }
    x->tls_begun = true;
    if (!tls_of(x)->begin(&x->tls, &psk, &hooks)) {
        return false;
    }
    /* The library holds its own copy of the key from here on. */
    urdos_wipe(x->psk, sizeof(x->psk));
    return true;
}

/* The next POST request into tx (clause 3.4.1). */
static bool build_request(urdos_card *card)
{
    urdos_scp81 *x = of(card);
    urdos_scp81_request rq;
    size_t n;

    memset(&rq, 0, sizeof(rq));
    rq.uri = x->uri;
    rq.uri_len = x->uri_len;
    rq.host = x->p.host;
    rq.host_len = x->p.host_len;
    rq.agent = x->p.agent;
    rq.agent_len = x->p.agent_len;
    rq.resume = x->resume;
    rq.has_status = x->has_status;
    rq.status = x->status;
    rq.etsi = x->status_etsi;
    rq.scws = x->scws;
    rq.body = x->response;
    rq.body_len = x->response_len;
    n = urdos_scp81_http_request(&rq, x->tx, sizeof(x->tx));
    if (n == 0u) {
        return false;
    }
    x->tx_len = (uint16_t)n;
    x->tx_at = 0u;
    x->request_ready = true;
    x->resume = false;
    return true;
}

/* A security domain's key sets: any of SCP80 or SCP03 (Figures 3-1 and 3-2: "at least one complete Key Set"). */
static bool has_key_sets(const urdos_fs *fs, uint8_t domain)
{
    uint8_t v;

    for (v = URDOS_SD_SCP80_FIRST; v <= URDOS_SD_SCP80_LAST; v++) {
        if (urdos_sd_keyset_present(fs, domain, v)) {
            return true;
        }
    }
    for (v = URDOS_SD_SCP03_FIRST; v <= URDOS_SD_SCP03_LAST; v++) {
        if (urdos_sd_keyset_present(fs, domain, v)) {
            return true;
        }
    }
    return false;
}

/*
 * Clause 3.3.3.2: the string is trusted when the domain that unwraps it (the session's) is the target, or the
 * target has no key set and is associated with it; otherwise the target verifies the protection with its own
 * Secure Channel (SCPxx of '01' to '7F'), which inside a string the card does not build yet: "security-error".
 */
static bool trusted(const urdos_card *card, uint8_t target)
{
    urdos_sd sd;
    /* The session's domain octet (URDOS_SCP81_DOMAIN_PLATFORM), its file system and its index there. */
    const urdos_fs *fs = domain_fs(card, card->scp81.p.domain);
    uint8_t own = URDOS_SCP81_DOMAIN_INDEX(card->scp81.p.domain);

    if (target == own) {
        return true;
    }
    if (fs == NULL || !urdos_sd_read(fs, target, &sd) || has_key_sets(fs, target)) {
        return false;
    }
    return sd.associated == own;
}

/* The application of an AID that is no security domain (an RFM instance, an application of the file system). */
static bool is_application(const urdos_fs *fs, const uint8_t *aid, uint8_t aid_len)
{
    urdos_rfm rfm;
    uint8_t i;
    uint8_t name[URDOS_DF_NAME_MAX];
    urdos_node node;

    for (i = 0u; i < URDOS_RFM_MAX; i++) {
        if (urdos_rfm_read(fs, i, &rfm) && rfm.aid_len == aid_len && memcmp(rfm.aid, aid, aid_len) == 0) {
            return true;
        }
    }
    for (node = urdos_fs_next_adf(fs, URDOS_NODE_NONE); node != URDOS_NODE_NONE; node = urdos_fs_next_adf(fs, node)) {
        if (urdos_fs_df_name(fs, node, name) == aid_len && memcmp(name, aid, aid_len) == 0) {
            return true;
        }
    }
    return false;
}

/* One remote APDU format string of a response: its command session, its run, its status and response string. */
static bool run_string(urdos_card *card, const urdos_scp81_response *r)
{
    urdos_scp81 *x = of(card);
    uint8_t aid[16];
    uint8_t aid_len = 0u;
    urdos_rfm instance;
    urdos_rfm_https https;
    bool ram = r->content == URDOS_SCP81_CONTENT_RAM;
    bool found = false;
    uint16_t answer_len = 0u;
    /* The session's domain on its file system (URDOS_SCP81_DOMAIN_PLATFORM: the ISD-R's record, the platform's). */
    const urdos_fs *fs = domain_fs(card, x->p.domain);
    bool on_platform = URDOS_SCP81_DOMAIN_ON_PLATFORM(x->p.domain);
    uint8_t index = URDOS_SCP81_DOMAIN_INDEX(x->p.domain);
    uint8_t i;

    x->has_status = true;
    x->status_etsi = !ram;
    x->response_len = 0u;
    x->strings++;
    if (r->has_target && !urdos_scp81_aid_of(r->target, r->target_len, aid, &aid_len)) {
        x->status = URDOS_SCP81_STATUS_UNKNOWN_APPLICATION;
        return true;
    }
    /* Clause 3.6: a new command session when the target or the content type changes. */
    if (!x->target_set || x->target_content != r->content || x->target_aid_len != (r->has_target ? aid_len : 0u)
        || (r->has_target && memcmp(x->target_aid, aid, aid_len) != 0)) {
        x->target_set = true;
        x->target_content = r->content;
        x->target_aid_len = r->has_target ? aid_len : 0u;
        memcpy(x->target_aid, aid, x->target_aid_len);
    }
    memset(&instance, 0, sizeof(instance));
    if (ram) {
        /* "If no X-Admin-Targeted-Application header is present ..., then the targeted Security Domain is the one that provides the PSK TLS security". */
        if (fs == NULL || (r->has_target && !urdos_sd_by_aid(fs, aid, aid_len, &index))) {
            x->status = (fs != NULL && !on_platform && is_application(fs, aid, aid_len)) ? URDOS_SCP81_STATUS_NOT_A_SECURITY_DOMAIN
                                                                                       : URDOS_SCP81_STATUS_UNKNOWN_APPLICATION;
            return true;
        }
        found = urdos_rfm_domain_instance(fs, index, &instance);
    } else if (r->has_target && !on_platform) {
        /* TS 102 225 v19 clause 8: the targeted application by its AID; here an RFM instance. */
        for (i = 0u; i < URDOS_RFM_MAX && !found; i++) {
            found = urdos_rfm_read(card->fs, i, &instance) && instance.aid_len == aid_len && memcmp(instance.aid, aid, aid_len) == 0;
        }
        index = instance.sd;
    }
    if (!found) {
        x->status = URDOS_SCP81_STATUS_UNKNOWN_APPLICATION;
        return true;
    }
    if (!trusted(card, index)) {
        x->status = URDOS_SCP81_STATUS_SECURITY_ERROR;
        return true;
    }
    https.level = urdos_scp81_suite_level(tls_of(x)->suite(&x->tls));
    https.domain = x->p.domain;
    https.kvn = x->p.kvn;
    https.kid = x->p.kid;
    /* The turn comes after its command's commit: the string's work is a transaction of its own. */
    if (!urdos_tx_begin(urdos_card_tx(card))) {
        return false;
    }
    urdos_rfm_run_https(card, &https, &instance, ram, x->script, (uint16_t)x->in_len, x->response, sizeof(x->response), &answer_len);
    if (!urdos_tx_commit(urdos_card_tx(card))) {
        return false;
    }
    x->response_len = answer_len;
    x->status = URDOS_SCP81_STATUS_OK;
    return true;
}

/*
 * A117: OMA SCWS V1.2.1 clause 14.3.2.1 steps 5 to 7: the HTTP command of the response's body forwarded to the SCWS
 * on a channel the agent (the session's domain) authenticated; the SCWS's response kept for the next POST.
 */
static void scws_forward(urdos_card *card, size_t len)
{
    urdos_scp81 *x = of(card);
    urdos_scws_request rq;
    urdos_scws s;
    urdos_scws_store store;
    urdos_scws_response out = { x->response, sizeof(x->response), 0u, false, false, 0u, 0u };
    urdos_scws_read read = urdos_scws_read_request(x->script, len, &rq);
    size_t body_len = 0u;
    uint16_t status = 0u;

    if (read == URDOS_SCWS_READ_OK && rq.chunked) {
        size_t used;
        read = urdos_scws_chunked(&x->script[rq.head_len], len - rq.head_len, &x->script[rq.head_len], len - rq.head_len, &used, &body_len);
    } else if (read == URDOS_SCWS_READ_OK) {
        body_len = rq.has_length ? rq.content_length : 0u;
        if (body_len > len - rq.head_len) {
            read = URDOS_SCWS_READ_MORE;
        }
    }
    status = (uint16_t)((read == URDOS_SCWS_READ_OK) ? 0u : (read == URDOS_SCWS_READ_LONG_URI) ? 414u : (read == URDOS_SCWS_READ_VERSION) ? 505u
           : (read == URDOS_SCWS_READ_LENGTH) ? 411u : (read == URDOS_SCWS_READ_LARGE) ? 413u : 400u);
    if (status == 0u) {
        urdos_scws_call call = { URDOS_SCWS_VIA_ADMIN, x->p.domain, true, &rq, &x->script[rq.head_len], body_len };
        if (!urdos_tx_begin(urdos_card_tx(card))) {
            status = 500u;
        } else if (!urdos_scws_card(card, &s, &store)) {
            urdos_tx_abort(urdos_card_tx(card));
            status = 503u;
        } else {
            urdos_scws_result res = urdos_scws_serve(&s, &call, &out);
            bool keep = res.status < 400u || res.status == 403u;
            if (keep ? !urdos_tx_commit(urdos_card_tx(card)) : (urdos_tx_abort(urdos_card_tx(card)), false)) {
                status = 500u;
            } else if (out.overflow) {
                status = 500u;
            }
        }
    }
    if (status != 0u) {
        out.len = urdos_scws_status_only(status, x->response, sizeof(x->response));
    }
    x->response_len = (uint16_t)out.len;
    x->has_status = true;
    x->status = URDOS_SCP81_STATUS_OK;
    x->status_etsi = false;
    x->scws_response = true;
    x->strings++;
}

/*
 * A117: OMA SCWS V1.2.1 clause 14.3.2.7.1: a response in an SCWS session. A body is forwarded; then the next URI,
 * else the last one ("Otherwise the last used URI MUST be used", 14.3.2.6.1); a 204 with neither ends the session.
 */
static void take_scws_response(urdos_card *card, const urdos_scp81_response *r)
{
    urdos_scp81 *x = of(card);
    bool body = r->status == 200u && r->body_len != 0u;

    x->scws = true;
    x->has_status = false;
    x->scws_response = false;
    if (body && r->content != URDOS_SCP81_CONTENT_SCWS) {
        note_http(x, r->status);
        tls_of(x)->close(&x->tls);
        x->final = true;
        x->ended = URDOS_SCP81_END_HTTP;
        return;
    }
    if (body) {
        scws_forward(card, r->body_len);
    }
    x->in_len = 0u;
    urdos_wipe(x->script, sizeof(x->script));
    if (r->has_next && r->next_len != 0u && r->next_len <= sizeof(x->uri)) {
        memcpy(x->uri, r->next, r->next_len);
        x->uri_len = (uint8_t)r->next_len;
        x->have_next = true;
        x->request_ready = false;
        return;
    }
    if (body && !r->has_next) {
        x->request_ready = false;
        return;
    }
    tls_of(x)->close(&x->tls);
    x->final = true;
    x->ended = (r->has_next) ? URDOS_SCP81_END_RESOURCES : URDOS_SCP81_END_DONE;
}

/* A whole response of the RAS (clause 3.4.2). False when the session ends with it. */
static void take_response(urdos_card *card, const urdos_scp81_response *r)
{
    urdos_scp81 *x = of(card);

    x->waiting_response = false;
    /* An SCWS session, or the switch to one (clause 3.4.3, OMA SCWS 14.3.2.7.1). */
    if ((r->status == 200u || r->status == 204u) && (x->scws || r->scws)) {
        take_scws_response(card, r);
        return;
    }
    /* Another protocol or content type is the SCWS administration agent's when the card has one (clauses 3.2, 3.4.3; A117). */
    if ((r->status == 200u || r->status == 204u)
        && (!r->protocol || (r->status == 200u && r->body_len != 0u && r->content != URDOS_SCP81_CONTENT_RAM && r->content != URDOS_SCP81_CONTENT_ETSI))
        && urdos_scp81_scws->take(card, r, x->script, (r->status == 200u) ? r->body_len : 0u)) {
        x->has_status = false;
        x->in_len = 0u;
        urdos_wipe(x->script, sizeof(x->script));
        if (r->has_next && r->next_len != 0u && r->next_len <= sizeof(x->uri)) {
            memcpy(x->uri, r->next, r->next_len);
            x->uri_len = (uint8_t)r->next_len;
            x->have_next = true;
            x->request_ready = false;
            return;
        }
        tls_of(x)->close(&x->tls);
        x->final = true;
        x->ended = URDOS_SCP81_END_DONE;
        return;
    }
    /*
     * OMA SCWS V1.2.1 clause 14.3.2.8 (Figure 4): in a session of the card administration agent "5xx HTTP
     * responses are considered as errors (the connection is closed), but the retry schema should be applied";
     * the Session Retry Policy follows the close (not final). Amendment B's sessions keep clause 3.4.2.
     */
    if (x->scws_agent && r->status >= 500u && r->status <= 599u) {
        note_http(x, r->status);
        tls_of(x)->close(&x->tls);
        return;
    }
    /* "If the Remote Administration Server was not able to process the last HTTP POST request ... The Security Domain shall close the Administration Session." */
    if ((r->status != 200u && r->status != 204u) || !r->protocol) {
        note_http(x, r->status);
        tls_of(x)->close(&x->tls);
        x->final = true;
        x->ended = URDOS_SCP81_END_HTTP;
        return;
    }
    if (r->status == 200u && r->body_len != 0u && r->content != URDOS_SCP81_CONTENT_RAM && r->content != URDOS_SCP81_CONTENT_ETSI) {
        /* "If Content-Type and X-Admin-Protocol are inconsistent, the session shall be closed." */
        note_http(x, r->status);
        tls_of(x)->close(&x->tls);
        x->final = true;
        x->ended = URDOS_SCP81_END_HTTP;
        return;
    }
    x->has_status = false;
    if (r->status == 200u && r->body_len != 0u) {
        x->in_len = (uint16_t)r->body_len;
        if (!run_string(card, r)) {
            tls_of(x)->close(&x->tls);
            x->final = true;
            x->ended = URDOS_SCP81_END_RESOURCES;
            return;
        }
    }
    x->in_len = 0u;
    urdos_wipe(x->script, sizeof(x->script));
    if (r->has_next && r->next_len != 0u && r->next_len <= sizeof(x->uri)) {
        memcpy(x->uri, r->next, r->next_len);
        x->uri_len = (uint8_t)r->next_len;
        x->have_next = true;
        x->request_ready = false;
        return;
    }
    /* No next URI: the final response; a string with it is processed and answered with nothing (clause 3.4.2). */
    tls_of(x)->close(&x->tls);
    x->final = true;
    x->ended = (r->has_next) ? URDOS_SCP81_END_RESOURCES : URDOS_SCP81_END_DONE;
}

/* The HTTP layer of an open session: false when the turn has to stop (a command is due or nothing can go on). */
static bool http(urdos_card *card)
{
    urdos_scp81 *x = of(card);
    urdos_scp81_response r;
    urdos_scp81_http_result result;
    size_t n;

    x->tls_open = true;
    if (x->final) {
        return true;
    }
    if (!x->request_ready && !x->waiting_response) {
        if (!build_request(card)) {
            tls_of(x)->close(&x->tls);
            x->final = true;
            x->ended = URDOS_SCP81_END_RESOURCES;
            return true;
        }
    }
    if (x->request_ready) {
        n = tls_of(x)->write(&x->tls, &x->tx[x->tx_at], (size_t)(x->tx_len - x->tx_at));
        x->tx_at = (uint16_t)(x->tx_at + n);
        if (x->tx_at < x->tx_len) {
            /* A record waits to go out: the next step says so. */
            return n != 0u || true;
        }
        x->request_ready = false;
        x->waiting_response = true;
        x->http_sent = true;
        x->requests++;
        x->in_len = 0u;
        if (x->p.has_timeout && x->p.timeout_seconds != 0u) {
            /* Clause 3.3.4: the RAS is unresponsive after the Inactivity Timeout (clause 3.8.8). */
            x->idle_for = x->requests;
            go(x, URDOS_SCP81_TIMEOUT_ARM);
            return false;
        }
        return true;
    }
    n = tls_of(x)->read(&x->tls, &x->in[x->in_len], sizeof(x->in) - x->in_len);
    x->in_len = (uint16_t)(x->in_len + n);
    result = urdos_scp81_http_response(x->in, x->in_len, x->script, sizeof(x->script), &r);
    if (result == URDOS_SCP81_HTTP_WHOLE) {
        take_response(card, &r);
        return true;
    }
    if (result != URDOS_SCP81_HTTP_MORE) {
        if (result != URDOS_SCP81_HTTP_TOO_LARGE) {
            note_failure(x, URDOS_SCWS_FAILURE_SERVER, NULL, 0u);
        }
        tls_of(x)->close(&x->tls);
        x->final = true;
        x->ended = (result == URDOS_SCP81_HTTP_TOO_LARGE) ? URDOS_SCP81_END_RESOURCES : URDOS_SCP81_END_HTTP;
        return true;
    }
    if (n != 0u) {
        return true;
    }
    if (feed(x)) {
        return true;
    }
    need_input(x);
    return false;
}

/* ---- the CoAP layer of an SCP82 session (GP Amendment M v1.0 clauses 3.3, 3.4, 3.6) ---- */

/* The session closes after the response or the failure it could not take (clause 3.4 with Amendment B's clause 3.4.2). */
static void coap_close(urdos_scp81 *x, uint8_t why)
{
    tls_of(x)->close(&x->tls);
    x->final = true;
    x->ended = why;
}

/* The next request of the session as a new CoAP exchange: its SCP82-Params in tx, its body the last string's responses. */
static bool coap_begin(urdos_card *card)
{
    urdos_scp81 *x = of(card);
    bool ok_status = x->has_status && x->status == URDOS_SCP81_STATUS_OK;
    size_t n = urdos_scp82_request_params(x->p.agent, x->p.agent_len, x->has_status, x->status, x->status_etsi, x->resume, x->tx,
                                          URDOS_SCP82_PARAMS_OUT_MAX);

    /* Table 3-5 '80' is "Mandatory": a request without it is no request (an Agent ID of length 0 never completes). */
    if (n == 0u || !urdos_coap_begin_scp82(&x->coap, x->p.host, x->p.host_len, (const uint8_t *)x->uri, x->uri_len, x->tx, n,
                                           ok_status ? x->response : NULL, ok_status ? x->response_len : 0u)) {
        return false;
    }
    x->coap_begun = true;
    x->resume = false;
    x->in_len = 0u;
    return true;
}

/*
 * The final response of an exchange read as Amendment B's session reads an HTTP response (clause 3.4: 2.04 for 200 and 204,
 * Location-Path and Location-Query for X-Admin-Next-URI, SCP82-Targeted-Application and SCP82-Content-Type for their
 * headers), then taken as it takes one. The body is in script (in_len octets).
 */
static void coap_response(urdos_card *card, const urdos_coap_message *m, uint8_t code)
{
    urdos_scp81 *x = of(card);
    urdos_scp81_response r;
    urdos_scp82_params q;
    char target[48];
    uint8_t next[URDOS_SCP81_URI_MAX];
    size_t next_len = 0u;
    bool has_next = false;

    memset(&r, 0, sizeof(r));
    r.protocol = true;
    r.protocol_present = true;
    if (code != URDOS_COAP_CODE(2u, 4u)) {
        /* "Only CoAP response code 2.04 shall be used to indicate success" (clause 3.4): another closes. */
        r.status = (uint16_t)((code >> 5) * 100u + (code & 0x1Fu));
        take_response(card, &r);
        return;
    }
    /*
     * Table 3-4: SCP82-Params "shall occur once in each SCP82 CoAP request or response (even if empty)"; Annex A.4's
     * last 2.04 has none, so a response without it is every default. One that does not read closes the session.
     */
    if ((m->has_scp82 && urdos_scp82_params_read(m->scp82, m->scp82_len, &q) != URDOS_SCP82_READ_OK)
        || !urdos_scp82_next_uri(m, next, sizeof(next), &next_len, &has_next)) {
        note_http(x, 0u);
        x->waiting_response = false;
        coap_close(x, URDOS_SCP81_END_HTTP);
        return;
    }
    if (!m->has_scp82) {
        memset(&q, 0, sizeof(q));
    }
    r.status = (x->in_len != 0u) ? 200u : 204u;
    r.body_len = x->in_len;
    r.content = urdos_scp82_response_content(&q);
    if (r.status == 200u && r.content == URDOS_SCP81_CONTENT_OTHER) {
        /* "If Content-Type and X-Admin-Protocol are inconsistent, the session shall be closed" (no SCWS over CoAP). */
        note_http(x, 200u);
        x->waiting_response = false;
        coap_close(x, URDOS_SCP81_END_HTTP);
        return;
    }
    if (q.has_target) {
        size_t t = urdos_scp81_aid_text(q.target, q.target_len, target, sizeof(target));

        r.has_target = true;
        r.target = target;
        r.target_len = t;
    }
    r.has_next = has_next;
    r.next = (const char *)next;
    r.next_len = next_len;
    take_response(card, &r);
}

/* An exchange over: its response taken, or its failure (a timeout is a breakdown, clause 3.5; the rest close). */
static void coap_over(urdos_card *card, urdos_coap_state st, const urdos_coap_message *m)
{
    urdos_scp81 *x = of(card);
    uint8_t code = urdos_coap_code(&x->coap);
    urdos_coap_why why = urdos_coap_why_of(&x->coap);

    x->coap_begun = false;
    urdos_coap_finish(&x->coap);
    if (st == URDOS_COAP_DONE) {
        coap_response(card, m, code);
    } else if (why == URDOS_COAP_WHY_TIMEOUT) {
        /* RFC 7252 clause 4.2's MAX_RETRANSMIT spent: the RAS "has become unresponsive" (Amendment B clause 3.3.4). */
        x->waiting_response = false;
        note_failure(x, URDOS_SCWS_FAILURE_CONNECTION_LOST, NULL, 0u);
        tls_of(x)->close(&x->tls);
    } else {
        /* A Reset, a block out of order, an Echo too often: the RAS could not process the request. */
        note_failure(x, URDOS_SCWS_FAILURE_SERVER, NULL, 0u);
        x->waiting_response = false;
        coap_close(x, URDOS_SCP81_END_HTTP);
    }
    urdos_wipe(x->in, sizeof(x->in));
}

/* The CoAP layer of an open DTLS session: false when the turn has to stop (a command is due or nothing can go on). */
static bool coap_layer(urdos_card *card)
{
    urdos_scp81 *x = of(card);
    uint8_t *message = &x->tx[URDOS_SCP82_TX_MESSAGE];
    urdos_coap_message m;
    urdos_coap_state st;
    const uint8_t *piece = NULL;
    size_t piece_len = 0u;
    size_t n;

    x->tls_open = true;
    if (x->final) {
        return true;
    }
    if (!x->coap_begun && !x->waiting_response && !coap_begin(card)) {
        coap_close(x, URDOS_SCP81_END_RESOURCES);
        return true;
    }
    /* A message due: the request, its next block, a retransmission, an empty ACK to a Confirmable response. */
    n = urdos_coap_next(&x->coap, message, URDOS_SCP82_COAP_MESSAGE, (uint16_t)(x->requests * 7919u + x->coap.sent));
    if (n != 0u) {
        if (tls_of(x)->write(&x->tls, message, n) != n) {
            coap_close(x, URDOS_SCP81_END_RESOURCES);
            return true;
        }
        if (!x->waiting_response) {
            x->waiting_response = true;
            x->http_sent = true;
            x->requests++;
            if (x->p.has_timeout && x->p.timeout_seconds != 0u) {
                /* Clause 3.3.4 of Amendment B (clause 3.5 of Amendment M: "identical"): the Inactivity Timeout. */
                x->idle_for = x->requests;
                go(x, URDOS_SCP81_TIMEOUT_ARM);
                return false;
            }
        }
        return true;
    }
    st = urdos_coap_state_of(&x->coap);
    if (x->coap_begun && (st == URDOS_COAP_DONE || st == URDOS_COAP_FAILED)) {
        memset(&m, 0, sizeof(m));
        coap_over(card, st, &m);
        return true;
    }
    n = tls_of(x)->read(&x->tls, x->in, sizeof(x->in));
    if (n != 0u) {
        /* A CoAP message is one record, whole (RFC 7252 clause 9.1); one longer than in is no message of the fragment's. */
        if (urdos_scp82_tls->record_left(&x->tls) != 0u) {
            coap_close(x, URDOS_SCP81_END_RESOURCES);
            return true;
        }
        st = urdos_coap_take_message(&x->coap, x->in, n, &piece, &piece_len, &m);
        if (piece_len != 0u) {
            if (piece_len > sizeof(x->script) - x->in_len) {
                /* A script longer than the card takes in one response (URDOS_SCP81_SCRIPT_MAX), as over HTTP. */
                x->coap_begun = false;
                urdos_coap_finish(&x->coap);
                x->waiting_response = false;
                coap_close(x, URDOS_SCP81_END_RESOURCES);
                return true;
            }
            memcpy(&x->script[x->in_len], piece, piece_len);
            x->in_len = (uint16_t)(x->in_len + piece_len);
        }
        if (st == URDOS_COAP_DONE || st == URDOS_COAP_FAILED) {
            coap_over(card, st, &m);
        }
        return true;
    }
    if (feed(x)) {
        return true;
    }
    need_input(x);
    return false;
}

/* The slices of a turn in the RUN step. */
static void run_session(urdos_card *card)
{
    urdos_scp81 *x = of(card);
    unsigned slice;

    if (!x->tls_begun) {
        if (!begin_tls(card)) {
            close_then(card, THEN_FINISH, URDOS_SCP81_END_RESOURCES);
            return;
        }
    }
    for (slice = 0u; slice < SLICES && x->step == URDOS_SCP81_RUN; slice++) {
        urdos_tls_state state = tls_of(x)->step(&x->tls);

        switch (state) {
        case URDOS_TLS_WANT_OUTPUT:
            x->out_len = (uint16_t)tls_of(x)->take_output(&x->tls, x->out, URDOS_SCP81_SEND_MAX);
            /* Octets of the datagram left after these: this piece is stored. */
            x->out_store = x->coaps && urdos_scp82_tls != NULL && urdos_scp82_tls->output_left(&x->tls) != 0u;
            if (x->out_len != 0u) {
                go(x, URDOS_SCP81_SEND);
            }
            break;
        case URDOS_TLS_WANT_INPUT:
            if (!feed(x)) {
                need_input(x);
            }
            break;
        case URDOS_TLS_WANT_STEP:
            break;
        case URDOS_TLS_OPEN:
            (void)(x->coaps ? coap_layer(card) : http(card));
            break;
        case URDOS_TLS_CLOSED:
            /* The session's own close after the final response, or the RAS's close_notify: the dialog ends. */
            close_then(card, x->final ? THEN_FINISH : THEN_SESSION_RETRY, x->final ? x->ended : URDOS_SCP81_END_NONE);
            return;
        default:
            if (x->coaps && !x->tls_open && tls_of(x)->why(&x->tls, NULL, NULL) == URDOS_TLS_REASON_TIMEOUT) {
                /*
                 * Over UDP the OPEN CHANNEL reaches no server, so a RAS that never answers the
                 * handshake is what a refused connection is over TCP: a connection failure (clause
                 * 3.3.1.1), the RAS IP Retry Policy, not a failure of a DTLS session that never was.
                 */
                note_failure(x, URDOS_SCWS_FAILURE_ESTABLISHMENT, NULL, 0u);
                close_then(card, THEN_CONNECT_FAILED, URDOS_SCP81_END_NONE);
                return;
            }
            /* "a failure of the underlying TLS session shall always be considered a fatal error" (clause 3.3.1.1). */
            note_failure(x, URDOS_SCWS_FAILURE_TLS, NULL, 0u);
            close_then(card, THEN_FINISH, URDOS_SCP81_END_SECURITY);
            return;
        }
    }
}

/*
 * The link broke (a failed command, Channel status): before the first request a connection failure, after it a
 * breakdown. Error code '03' with the Channel status of `objects` when it has one (OMA SCWS V1.2.1 clause 14.3.2.9.14).
 */
static void broken(urdos_card *card, const uint8_t *objects, uint16_t len)
{
    urdos_scp81 *x = of(card);

    if (x->final) {
        close_then(card, THEN_FINISH, x->ended);
        return;
    }
    note_object(x, URDOS_SCWS_FAILURE_CONNECTION_LOST, objects, len, URDOS_CAT_TAG_CHANNEL_STATUS);
    close_then(card, x->http_sent ? THEN_SESSION_RETRY : THEN_CONNECT_FAILED, URDOS_SCP81_END_NONE);
}

/* ---- the DNS exchange ---- */

static bool dns_query(urdos_scp81 *x)
{
    size_t n;

    x->dns_id = (uint16_t)(x->dns_id + 1u);
    n = urdos_scp81_dns_query(x->dns_id, (x->dns_phase == 0u) ? URDOS_SCP81_QTYPE_AAAA : URDOS_SCP81_QTYPE_A, x->p.fqdn, x->p.fqdn_len,
                              x->out, sizeof(x->out));
    x->out_len = (uint16_t)n;
    x->rx_len = 0u;
    return n != 0u;
}

/* What came of the DNS server: the answer to the query of the phase, then the next query, or the end of the exchange. */
static void dns_answer(urdos_card *card)
{
    urdos_scp81 *x = of(card);
    urdos_scp81_dns_result result;

    if (x->available != 0u) {
        go(x, URDOS_SCP81_DNS_RECEIVE);
        return;
    }
    result = urdos_scp81_dns_answer(x->rx, x->rx_len, x->dns_id, (x->dns_phase == 0u) ? URDOS_SCP81_QTYPE_AAAA : URDOS_SCP81_QTYPE_A,
                                    x->p.fqdn, x->p.fqdn_len, &x->resolved);
    x->rx_len = 0u;
    if (result == URDOS_SCP81_DNS_MISMATCH) {
        /* Not the answer to this query: the wait goes on. */
        go(x, URDOS_SCP81_DNS_WAIT);
        return;
    }
    if (result == URDOS_SCP81_DNS_MALFORMED) {
        close_then(card, THEN_DNS_RETRY, URDOS_SCP81_END_NONE);
        return;
    }
    if (x->dns_phase == 0u) {
        x->dns_phase = 1u;
        if (!dns_query(x)) {
            close_then(card, THEN_FINISH, URDOS_SCP81_END_RESOURCES);
            return;
        }
        go(x, URDOS_SCP81_DNS_SEND);
        return;
    }
    close_then(card, THEN_DNS_DONE, URDOS_SCP81_END_NONE);
}

/* ---- the toolkit application ---- */

static void start(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    wipe_exchange(x);
    x->ended = URDOS_SCP81_END_NONE;
    x->final = false;
    /*
     * Each session starts as Amendment B's: urdos_scp81_trigger_scws makes it the SCWS's after this, and a
     * response of the SCWS's protocol does during it (the flags outlived the SCWS session that set them).
     */
    x->scws = false;
    x->scws_agent = false;
    x->scws_response = false;
    /* The origin is the SCWS trigger's (urdos_scp81_trigger_scws_from sets it after this); no error yet. */
    memset(&x->origin, 0, sizeof(x->origin));
    x->fail_code = URDOS_SCWS_FAILURE_NONE;
    x->fail_context_len = 0u;
    x->http_sent = false;
    x->resume = false;
    x->have_next = false;
    x->has_status = false;
    x->target_set = false;
    x->channel = 0u;
    memcpy(x->uri, x->p.uri, x->p.uri_len);
    x->uri_len = x->p.uri_len;
    x->coaps = x->p.coap;
    x->session_left = x->p.session_retry.set ? x->p.session_retry.counter : 0u;
    x->sessions++;
    attempt(card);
}

urdos_scp81_check urdos_scp81_trigger(urdos_card *card, uint8_t domain, const uint8_t *message, uint16_t len)
{
    urdos_scp81 *x = of(card);
    urdos_scp81_check check;

    if (x->step != URDOS_SCP81_IDLE) {
        /* Clause 3.3.1: held, and checked when its turn comes (the parameters may have changed by then). */
        if (x->queued || len > URDOS_SCP81_TRIGGER_MAX) {
            return URDOS_SCP81_BUSY;
        }
        x->queued = true;
        x->queued_domain = domain;
        x->queued_len = (uint8_t)len;
        memcpy(x->queued_message, message, len);
        /* The requester travels with the queued trigger, so that the running session's end is not reported to it. */
        x->queued_requester = x->next_requester;
        return URDOS_SCP81_TAKEN;
    }
    check = urdos_scp81_params_of(card, domain, message, len, &x->p);
    if (check != URDOS_SCP81_TAKEN) {
        memset(&x->p, 0, sizeof(x->p));
        return check;
    }
    /* Before start(), which may end the session at once (no address): that end is the requester's too. */
    x->requester = x->next_requester;
    start(card);
    urdos_toolkit_events_changed(card);
    return URDOS_SCP81_TAKEN;
}

urdos_scp81_check urdos_scp81_trigger_on(urdos_card *card, bool platform, uint8_t domain, const uint8_t *message, uint16_t len)
{
    /* The ISD-R's record on the platform's file system, by the domain octet's b8. */
    if (platform && domain >= URDOS_SCP81_DOMAIN_PLATFORM) {
        return URDOS_SCP81_NO_SCP81;
    }
    return urdos_scp81_trigger(card, platform ? (uint8_t)(domain | URDOS_SCP81_DOMAIN_PLATFORM) : domain, message, len);
}

urdos_scp81_check urdos_scp81_trigger_for(urdos_card *card, bool platform, uint8_t domain, const uint8_t *message, uint16_t len,
                                          const urdos_scp81_requester *requester)
{
    urdos_scp81 *x = of(card);
    urdos_scp81_check check;

    memset(&x->next_requester, 0, sizeof(x->next_requester));
    if (requester != NULL && requester->aid_len <= sizeof(requester->aid)) {
        x->next_requester = *requester;
    }
    check = urdos_scp81_trigger_on(card, platform, domain, message, len);
    memset(&x->next_requester, 0, sizeof(x->next_requester));
    return check;
}

urdos_scp81_check urdos_scp81_trigger_scws_from(urdos_card *card, uint8_t domain, const uint8_t *message, uint16_t len,
                                                const urdos_scp81_origin *origin)
{
    urdos_scp81 *x = of(card);
    bool idle = x->step == URDOS_SCP81_IDLE;
    urdos_scp81_check check = urdos_scp81_trigger(card, domain, message, len);

    /*
     * A trigger held while a session runs is taken as Amendment B's, and its origin is not kept (D28); one started now is
     * the SCWS's from its first POST, with what its SMS carried for a failure report (clause 14.3.2.9.7).
     */
    if (check == URDOS_SCP81_TAKEN && idle) {
        x->scws = true;
        x->scws_agent = true;
        if (origin != NULL && origin->known) {
            x->origin = *origin;
        }
    }
    return check;
}

urdos_scp81_check urdos_scp81_trigger_scws(urdos_card *card, uint8_t domain, const uint8_t *message, uint16_t len)
{
    return urdos_scp81_trigger_scws_from(card, domain, message, len, NULL);
}

void urdos_scp81_clear(urdos_card *card)
{
    urdos_scp81 *x = of(card);
    uint16_t sessions = x->sessions;
    uint16_t strings = x->strings;
    uint16_t requests = x->requests;
    uint16_t reports = x->reports;
    uint8_t ended = x->ended;

    end_tls(x);
    urdos_wipe(x, sizeof(*x));
    x->sessions = sessions;
    x->strings = strings;
    x->requests = requests;
    x->reports = reports;
    x->ended = ended;
}

static void session_turn(urdos_card *card);

static void scp81_run(urdos_card *card)
{
    urdos_scp81 *x = of(card);
    uint8_t told;

    /*
     * The reports owed, oldest first, before anything else of the turn (they need no command). Each
     * is taken off before the call: the applet's report may ask for a session, which may end at
     * once and owe another, which waits for the next turn (at most URDOS_SCP81_REPORTS_DUE here).
     */
    for (told = 0u; told < URDOS_SCP81_REPORTS_DUE && x->reports_due != 0u; told++) {
        urdos_scp81_requester who = x->report_to[0];
        uint8_t end = x->report_end[0];

        memmove(&x->report_to[0], &x->report_to[1], sizeof(x->report_to[0]) * (URDOS_SCP81_REPORTS_DUE - 1u));
        memmove(&x->report_end[0], &x->report_end[1], URDOS_SCP81_REPORTS_DUE - 1u);
        x->reports_due--;
        memset(&x->report_to[x->reports_due], 0, sizeof(x->report_to[0]));
        urdos_applet_rt_admin_session_ended(card, who.instance, who.aid, who.aid_len, end);
    }

    /*
     * The failure report's SEND SHORT MESSAGE before anything of the next session (the objects were made when the
     * last one was abandoned); dropped when the terminal does not offer the command (TS 102 223 v18.3 clause 5.2).
     */
    if (x->report_sending) {
        return;
    }
    if (x->report_pending) {
        if (!urdos_terminal_offers(card, PROFILE_SMS_BYTE, PROFILE_SMS_BIT)) {
            x->report_pending = false;
            urdos_wipe(x->report_objects, sizeof(x->report_objects));
            x->report_len = 0u;
        } else if (urdos_proactive_issue(card, URDOS_SCP81_OWNER, CMD_SEND_SHORT_MESSAGE, 0x00u, URDOS_CAT_DEVICE_NETWORK, x->report_objects,
                                         x->report_len)) {
            x->report_sending = true;
            x->reports++;
            return;
        } else {
            return;
        }
    }
    /* A poll due starts its session now (urdos_ras_poll_start asks that none runs or waits). */
    (void)urdos_ras_poll_start(card);
    session_turn(card);
    if (card->proactive.state == URDOS_PROACTIVE_IDLE) {
        (void)urdos_ras_poll_issue(card);
    }
}

/* The session's own turn: its slices of TLS and HTTP, and its next command. */
static void session_turn(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    if (x->step == URDOS_SCP81_RUN) {
        run_session(card);
    }
    if (x->step == URDOS_SCP81_IDLE || x->step == URDOS_SCP81_RUN || x->step == URDOS_SCP81_WAIT || x->step == URDOS_SCP81_DNS_WAIT
        || x->step == URDOS_SCP81_RETRY_WAIT) {
        return;
    }
    if (issue(card)) {
        return;
    }
    /* What the terminal's profile does not offer: */
    switch (x->step) {
    case URDOS_SCP81_ARM:
        /* No timer: the retry at once ("there is no requirement for an implementation to actually use a timer", clause 3.8.3). */
        proceed(card);
        break;
    case URDOS_SCP81_TIMEOUT_ARM:
        go(x, URDOS_SCP81_RUN);
        break;
    case URDOS_SCP81_RTX_ARM:
        /* No timer: the wait for the server alone (its retransmissions, or the Inactivity Timeout). */
        go(x, URDOS_SCP81_WAIT);
        break;
    case URDOS_SCP81_DNS_ASK:
        dns_from_lists(card);
        break;
    case URDOS_SCP81_OPEN:
    case URDOS_SCP81_DNS_OPEN:
        /* No BIP at all: nothing to retry with. */
        note_failure(x, URDOS_SCWS_FAILURE_ESTABLISHMENT, NULL, 0u);
        finish(card, URDOS_SCP81_END_RESOURCES);
        break;
    default:
        finish(card, URDOS_SCP81_END_RESOURCES);
        break;
    }
}

/* The channel a TERMINAL RESPONSE to OPEN CHANNEL assigned (clause 8.56); false when it names none. */
static bool take_channel(urdos_scp81 *x, const uint8_t *objects, uint16_t len)
{
    const uint8_t *v;
    uint16_t n;

    if (!urdos_cat_object_defined(objects, len, URDOS_CAT_TAG_CHANNEL_STATUS, &v, &n) || n != 2u || CHANNEL_ID(v[0]) == 0u) {
        return false;
    }
    x->channel = CHANNEL_ID(v[0]);
    return true;
}

static bool take_received(urdos_scp81 *x, const uint8_t *objects, uint16_t len)
{
    const uint8_t *v;
    uint16_t n;
    const uint8_t *rest;
    uint16_t rest_len;

    if (!urdos_cat_object(objects, len, URDOS_CAT_TAG_CHANNEL_DATA, &v, &n) || (size_t)x->rx_len + n > sizeof(x->rx)) {
        return false;
    }
    memcpy(&x->rx[x->rx_len], v, n);
    x->rx_len = (uint16_t)(x->rx_len + n);
    x->available = (urdos_cat_object_defined(objects, len, URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &rest, &rest_len) && rest_len == 1u) ? rest[0] : 0u;
    x->data_pending = false;
    /* UDP (TS 102 223 v18.3 clause 6.4.29): nothing left in the buffer is the end of the SDU, one datagram. */
    x->datagram_ends = x->coaps && x->available == 0u;
    return true;
}

/* The DNS server addresses of the TERMINAL RESPONSE to the request (clause 8.104: type of address and address). */
static void take_dns_servers(urdos_scp81 *x, const uint8_t *objects, uint16_t len)
{
    uint16_t at = 0u;
    urdos_ctlv item;

    memset(&x->dns, 0, sizeof(x->dns));
    while (objects != NULL && urdos_ctlv_next(objects, len, &at, &item) == URDOS_CTLV_OK) {
        if (!item.three_byte && item.tag == URDOS_CAT_TAG_DNS_SERVER_ADDRESS && x->dns.count < URDOS_SCP81_IP_MAX
            && ((item.len == 5u && item.value[0] == IPV4) || (item.len == 17u && item.value[0] == IPV6))) {
            x->dns.ip[x->dns.count].type = item.value[0];
            memcpy(x->dns.ip[x->dns.count].octets, &item.value[1], (size_t)item.len - 1u);
            x->dns.count++;
        }
    }
}

static void scp81_outcome(urdos_card *card, const uint8_t *response, uint16_t len)
{
    urdos_scp81 *x = of(card);
    const urdos_proactive_outcome *o = &card->proactive.outcome;
    bool performed = o->kind == URDOS_OUTCOME_ANSWERED && o->has_result && urdos_cat_result_class_of(o->general) == URDOS_CAT_RESULT_PERFORMED;

    /* The answer to the poll's TIMER MANAGEMENT. */
    if (urdos_ras_poll_outcome(card, response, len)) {
        return;
    }
    /* The failure report's answer, whatever it is, ends it (one attempt); the session's step is not touched. */
    if (x->report_sending) {
        x->report_sending = false;
        x->report_pending = false;
        urdos_wipe(x->report_objects, sizeof(x->report_objects));
        x->report_len = 0u;
        urdos_toolkit_events_changed(card);
        return;
    }
    switch (x->step) {
    case URDOS_SCP81_OPEN:
        if (performed && take_channel(x, response, len)) {
            x->final = false;
            go(x, URDOS_SCP81_RUN);
        } else {
            /* Clause 3.2: an OPEN CHANNEL rejected, temporary or permanent alike, is a failure of the link. */
            x->channel = 0u;
            /* Error code '01' with "the Terminal Response of the Open Channel Command" (its Result). */
            note_object(x, URDOS_SCWS_FAILURE_ESTABLISHMENT, (o->kind == URDOS_OUTCOME_ANSWERED) ? response : NULL, len, URDOS_CAT_TAG_RESULT);
            connect_failed(card);
        }
        break;
    case URDOS_SCP81_SEND:
        if (performed) {
            x->out_len = 0u;
            go(x, URDOS_SCP81_RUN);
        } else {
            broken(card, response, len);
        }
        break;
    case URDOS_SCP81_RECEIVE:
        if (performed && take_received(x, response, len)) {
            go(x, URDOS_SCP81_RUN);
        } else {
            broken(card, response, len);
        }
        break;
    case URDOS_SCP81_CLOSE:
    case URDOS_SCP81_DNS_CLOSE:
    case URDOS_SCP81_DNS_ASK_CLOSE:
        /* Whatever the terminal answers, the channel is the card's no more. */
        x->channel = 0u;
        do_then(card);
        break;
    case URDOS_SCP81_ARM:
        if (performed) {
            go(x, URDOS_SCP81_RETRY_WAIT);
        } else {
            proceed(card);
        }
        break;
    case URDOS_SCP81_TIMEOUT_ARM:
        go(x, URDOS_SCP81_RUN);
        break;
    case URDOS_SCP81_RTX_ARM:
        /* The retransmission timer runs at the terminal; the wait, or the octets that came meanwhile. */
        x->rtx_armed = performed;
        go(x, (x->data_pending || x->available != 0u) ? URDOS_SCP81_RECEIVE : URDOS_SCP81_WAIT);
        break;
    case URDOS_SCP81_DNS_ASK:
        take_dns_servers(x, response, len);
        x->channel = 0u;
        if (performed && take_channel(x, response, len)) {
            x->then = THEN_DNS_ASKED;
            go(x, URDOS_SCP81_DNS_ASK_CLOSE);
        } else {
            dns_asked(card);
        }
        break;
    case URDOS_SCP81_DNS_OPEN:
        if (performed && take_channel(x, response, len)) {
            x->dns_phase = 0u;
            if (!dns_query(x)) {
                close_then(card, THEN_FINISH, URDOS_SCP81_END_RESOURCES);
                break;
            }
            go(x, URDOS_SCP81_DNS_SEND);
        } else {
            x->channel = 0u;
            note_object(x, URDOS_SCWS_FAILURE_ESTABLISHMENT, (o->kind == URDOS_OUTCOME_ANSWERED) ? response : NULL, len, URDOS_CAT_TAG_RESULT);
            dns_retry(card);
        }
        break;
    case URDOS_SCP81_DNS_SEND:
        if (performed) {
            x->out_len = 0u;
            go(x, URDOS_SCP81_DNS_WAIT);
            if (x->data_pending) {
                go(x, URDOS_SCP81_DNS_RECEIVE);
            }
        } else {
            close_then(card, THEN_DNS_RETRY, URDOS_SCP81_END_NONE);
        }
        break;
    case URDOS_SCP81_DNS_RECEIVE:
        if (performed && take_received(x, response, len)) {
            dns_answer(card);
        } else {
            close_then(card, THEN_DNS_RETRY, URDOS_SCP81_END_NONE);
        }
        break;
    default:
        break;
    }
}

static urdos_sw scp81_event(urdos_card *card, uint8_t event, const uint8_t *objects, uint16_t len)
{
    urdos_scp81 *x = of(card);
    const uint8_t *v;
    uint16_t n;

    if (x->channel == 0u || !urdos_cat_object_defined(objects, len, URDOS_CAT_TAG_CHANNEL_STATUS, &v, &n) || n != 2u || CHANNEL_ID(v[0]) != x->channel) {
        return URDOS_SW_OK;
    }
    if (event == URDOS_CAT_EVENT_DATA_AVAILABLE) {
        const uint8_t *l;
        uint16_t ln;

        x->data_pending = true;
        x->available = (urdos_cat_object_defined(objects, len, URDOS_CAT_TAG_CHANNEL_DATA_LENGTH, &l, &ln) && ln == 1u) ? l[0] : 0u;
        if (x->step == URDOS_SCP81_WAIT) {
            go(x, URDOS_SCP81_RECEIVE);
        } else if (x->step == URDOS_SCP81_DNS_WAIT) {
            go(x, URDOS_SCP81_DNS_RECEIVE);
        }
        return URDOS_SW_OK;
    }
    if (event == URDOS_CAT_EVENT_CHANNEL_STATUS && ((v[0] & LINK_ESTABLISHED) == 0u || v[1] == LINK_DROPPED)) {
        /* Clause 3.3.4: "a communication breakdown ... would be reported as a specific event by the ME". */
        x->channel = 0u;
        if (x->step == URDOS_SCP81_DNS_WAIT || x->step == URDOS_SCP81_DNS_SEND || x->step == URDOS_SCP81_DNS_RECEIVE) {
            close_then(card, THEN_DNS_RETRY, URDOS_SCP81_END_NONE);
        } else if (x->step == URDOS_SCP81_RUN || x->step == URDOS_SCP81_WAIT || x->step == URDOS_SCP81_SEND
                   || x->step == URDOS_SCP81_RECEIVE || x->step == URDOS_SCP81_TIMEOUT_ARM || x->step == URDOS_SCP81_RTX_ARM) {
            broken(card, objects, len);
        }
    }
    return URDOS_SW_OK;
}

static urdos_sw scp81_timer(urdos_card *card, uint8_t timer, const uint8_t value[3])
{
    urdos_scp81 *x = of(card);

    (void)value;
    if (timer == URDOS_RAS_POLL_TIMER) {
        /* The poll's timer; its turn comes with the next free slot. */
        urdos_ras_poll_expired(card);
    } else if (timer == URDOS_SCP81_TIMER_RETRY && x->step == URDOS_SCP81_RETRY_WAIT) {
        proceed(card);
    } else if (timer == URDOS_SCP81_TIMER_RETRY && x->rtx_armed) {
        /*
         * A DTLS or CoAP retransmission timer ran out. In the wait, the one that runs has its expiry (the
         * next step sends the flight or the message again, or fails after the last); otherwise it is spent.
         */
        x->rtx_armed = false;
        if (x->step == URDOS_SCP81_WAIT && x->coaps && x->tls_begun && urdos_scp82_tls != NULL) {
            if (urdos_scp82_tls->timer(&x->tls) != 0u) {
                urdos_scp82_tls->expire(&x->tls);
            } else if (x->coap_begun && urdos_coap_timer(&x->coap) != 0u) {
                (void)urdos_coap_expire(&x->coap);
            }
            go(x, URDOS_SCP81_RUN);
        }
    } else if (timer == URDOS_SCP81_TIMER_IDLE && x->waiting_response && x->idle_for == x->requests) {
        /* The RAS "has become unresponsive" (clause 3.3.4): the Session Retry Policy, as for a breakdown. */
        broken(card, NULL, 0u);
    } else if (timer == URDOS_SCP81_TIMER_IDLE && x->step == URDOS_SCP81_DNS_WAIT) {
        /* "the DNS server does not answer any of the queries" (clause 3.10.4). */
        close_then(card, THEN_DNS_RETRY, URDOS_SCP81_END_NONE);
    }
    return URDOS_SW_OK;
}

static void scp81_profile(urdos_card *card)
{
    urdos_scp81 *x = of(card);

    /*
     * A new CAT session of the terminal: its channels and timers are gone. A delay that waited is
     * over. A failure report that was out is issued again to the new session (its answer never
     * came). The polls' timer is gone too; their settings are read again as a new CAT session's.
     */
    x->report_sending = false;
    urdos_ras_poll_profile(card);
    if (x->step == URDOS_SCP81_RETRY_WAIT || x->step == URDOS_SCP81_ARM) {
        proceed(card);
        return;
    }
    if (x->channel != 0u) {
        x->channel = 0u;
        if (x->step == URDOS_SCP81_DNS_WAIT || x->step == URDOS_SCP81_DNS_SEND || x->step == URDOS_SCP81_DNS_RECEIVE) {
            close_then(card, THEN_DNS_RETRY, URDOS_SCP81_END_NONE);
        } else if (x->step != URDOS_SCP81_IDLE) {
            broken(card, NULL, 0u);
        }
    }
}

static bool scp81_active(const urdos_card *card)
{
    return urdos_scp81_active(card);
}

static const uint8_t scp81_events[] = { URDOS_CAT_EVENT_DATA_AVAILABLE, URDOS_CAT_EVENT_CHANNEL_STATUS };

const urdos_toolkit_application urdos_scp81_application = {
    URDOS_SCP81_OWNER,
    scp81_events,
    (uint8_t)sizeof(scp81_events),
    (uint8_t)((1u << (URDOS_SCP81_TIMER_RETRY - 1u)) | (1u << (URDOS_SCP81_TIMER_IDLE - 1u)) | (1u << (URDOS_RAS_POLL_TIMER - 1u))),
    scp81_profile,
    scp81_outcome,
    scp81_event,
    scp81_timer,
    scp81_run,
    scp81_active,
    NULL,
};
