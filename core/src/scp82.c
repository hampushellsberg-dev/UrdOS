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
 * UrdOS: what GP Amendment M v1.0 adds to Amendment B's parameters and messages (urdos/scp82.h): the SCP82 Parameter TLVs
 * of the SCP82-Params option (clause 3.4, Table 3-5), the CoAP Administration URI 'AC' (clause 3.7, Table 3-6) and the
 * "i" of SCP82 (clauses 3.2.1 and 3.2.2, Table 3-2). Nothing here keeps state.
 */
#include <string.h>

#include "urdos/scp81.h"
#include "urdos/scp82.h"

/* Table 3-2: b3 DTLS 1.2, b4 DTLS 1.3 (the bits of TLS 1.2 and 1.3 in Amendment B's Table 3-1). */
#define I_VERSIONS 0x0Cu

/* The lowest and the highest version bit set among `i`'s versions (0 for none). */
static uint8_t lowest(uint8_t i)
{
    uint8_t v = (uint8_t)(i & I_VERSIONS);

    return (uint8_t)(v & (uint8_t)(0u - v));
}

static uint8_t highest(uint8_t i)
{
    uint8_t v = (uint8_t)(i & I_VERSIONS);

    return (v & 0x08u) != 0u ? 0x08u : v;
}

bool urdos_scp82_options_taken(uint8_t i)
{
    /* Clause 3.2.1: "indicating all the DTLS versions supported by the Security Domain"; an "i" of none supports none. */
    return i != 0u && (i & (uint8_t)~URDOS_SCP82_I_SUPPORTED) == 0u;
}

bool urdos_scp82_options_update_allowed(uint8_t old_i, uint8_t new_i)
{
    /*
     * Amendment B v1.2 clause 3.2.2, which clause 3.2.2 applies with "SCP81 ... replaced with SCP82 and TLS ... with DTLS":
     * "rejected if either the specified SCP is not supported by the Security Domain or the specified implementation
     * options are not supported by the card implementation", and if "The lowest ... version specified in the new value is
     * lower than the lowest ... in the previous value; or The highest ... in the new value is lower than the highest".
     */
    if (!urdos_scp82_options_taken(new_i) || !urdos_scp82_options_taken(old_i)) {
        return false;
    }
    return lowest(new_i) >= lowest(old_i) && highest(new_i) >= highest(old_i);
}

/* A TLV of a one-octet tag and a BER length of one octet or '81' and one; false when it does not read. */
static bool tlv_at(const uint8_t *data, size_t len, size_t *at, uint8_t *tag, const uint8_t **value, size_t *value_len)
{
    size_t n;

    if (*at >= len || len - *at < 2u) {
        return false;
    }
    *tag = data[*at];
    n = data[*at + 1u];
    *at += 2u;
    if (n == 0x81u) {
        if (*at >= len || data[*at] < 0x80u) {
            return false;
        }
        n = data[(*at)++];
    } else if (n > 0x7Fu) {
        return false;
    }
    if (n > len - *at) {
        return false;
    }
    *value = &data[*at];
    *value_len = n;
    *at += n;
    return true;
}

bool urdos_scp82_uri_sound(const uint8_t *value, size_t len)
{
    size_t at = 0u;
    bool query = false;

    if (len != 0u && value == NULL) {
        return false;
    }
    while (at < len) {
        uint8_t tag;
        const uint8_t *v;
        size_t n;

        /* Table 3-6: '8C' "1-n" repeated, then '8D' "1-n" repeated. */
        if (!tlv_at(value, len, &at, &tag, &v, &n) || n == 0u) {
            return false;
        }
        if (tag == URDOS_SCP82_TAG_URI_QUERY) {
            query = true;
        } else if (tag != URDOS_SCP82_TAG_URI_PATH || query) {
            return false;
        }
    }
    return true;
}

/* Table 3-5's rows by place: the tag, the bounds. */
typedef struct {
    uint8_t tag;
    uint8_t min;
    uint8_t max;
} row;

static const row rows[] = {
#define URDOS_SCP82_ROW(tag, name, min, max, request, response) { (tag), (min), (max) },
    URDOS_SCP82_PARAMETER_TABLE(URDOS_SCP82_ROW)
#undef URDOS_SCP82_ROW
};

urdos_scp82_read urdos_scp82_params_read(const uint8_t *value, size_t len, urdos_scp82_params *out)
{
    size_t at = 0u;
    size_t next = 0u;

    memset(out, 0, sizeof(*out));
    if (len != 0u && value == NULL) {
        return URDOS_SCP82_READ_MALFORMED;
    }
    while (at < len) {
        uint8_t tag;
        const uint8_t *v;
        size_t n;
        size_t place;

        if (!tlv_at(value, len, &at, &tag, &v, &n)) {
            return URDOS_SCP82_READ_MALFORMED;
        }
        for (place = 0u; place < sizeof(rows) / sizeof(rows[0]) && rows[place].tag != tag; place++) {
        }
        if (place == sizeof(rows) / sizeof(rows[0])) {
            return URDOS_SCP82_READ_MALFORMED;
        }
        /* "If included it must be included in the order listed in Table 3-5": each after the one before, none twice. */
        if (place < next) {
            return URDOS_SCP82_READ_ORDER;
        }
        next = place + 1u;
        if (n < rows[place].min || n > rows[place].max) {
            return URDOS_SCP82_READ_LENGTH;
        }
        switch (tag) {
        case 0x80u:
            out->has_admin_from = true;
            out->admin_from = v;
            out->admin_from_len = (uint8_t)n;
            break;
        case 0x81u:
            out->has_target = true;
            out->target_len = (uint8_t)n;
            memcpy(out->target, v, n);
            break;
        case 0x82u:
            out->has_content = true;
            out->content_len = (uint8_t)n;
            out->content = v[0];
            break;
        case 0x83u:
            if (v[0] < URDOS_SCP82_STATUS_OK || v[0] > URDOS_SCP82_STATUS_SECURITY_ERROR) {
                return URDOS_SCP82_READ_VALUE;
            }
            out->has_status = true;
            out->status = v[0];
            break;
        default:
            out->resume = true;
            break;
        }
    }
    return URDOS_SCP82_READ_OK;
}

/* One TLV written at *at (BER length); false when it does not fit. */
static bool put(uint8_t *out, size_t cap, size_t *at, uint8_t tag, const uint8_t *value, size_t len)
{
    size_t head = (len < 0x80u) ? 2u : 3u;

    if (len > 0xFFu || head + len > cap - *at) {
        return false;
    }
    out[(*at)++] = tag;
    if (len >= 0x80u) {
        out[(*at)++] = 0x81u;
    }
    out[(*at)++] = (uint8_t)len;
    if (len != 0u) {
        memcpy(&out[*at], value, len);
    }
    *at += len;
    return true;
}

size_t urdos_scp82_params_write(const urdos_scp82_params *p, uint8_t *out, size_t cap, bool *ok)
{
    size_t at = 0u;
    bool fits = p != NULL && (out != NULL || cap == 0u);

    /* Table 3-5's order: '80', '81', '82', '83', '84'. */
    if (fits && p->has_admin_from) {
        fits = p->admin_from_len != 0u && put(out, cap, &at, 0x80u, p->admin_from, p->admin_from_len);
    }
    if (fits && p->has_target) {
        fits = p->target_len >= 5u && p->target_len <= 16u && put(out, cap, &at, 0x81u, p->target, p->target_len);
    }
    if (fits && p->has_content) {
        fits = put(out, cap, &at, 0x82u, &p->content, 1u);
    }
    if (fits && p->has_status) {
        fits = put(out, cap, &at, 0x83u, &p->status, 1u);
    }
    if (fits && p->resume) {
        fits = put(out, cap, &at, 0x84u, NULL, 0u);
    }
    if (ok != NULL) {
        *ok = fits;
    }
    return fits ? at : 0u;
}

uint8_t urdos_scp82_response_content(const urdos_scp82_params *p)
{
    if (!p->has_content) {
        return URDOS_SCP81_CONTENT_RAM;
    }
    if (p->content_len != 1u) {
        return URDOS_SCP81_CONTENT_OTHER;
    }
    if (p->content == URDOS_SCP82_CONTENT_RAM) {
        return URDOS_SCP81_CONTENT_RAM;
    }
    return p->content == URDOS_SCP82_CONTENT_RFM ? URDOS_SCP81_CONTENT_ETSI : URDOS_SCP81_CONTENT_OTHER;
}

size_t urdos_scp82_request_params(const char *agent, size_t agent_len, bool has_status, uint8_t status, bool rfm, bool resume, uint8_t *out,
                                  size_t cap)
{
    urdos_scp82_params q;
    bool ok = false;
    size_t n;

    memset(&q, 0, sizeof(q));
    if (agent_len > 0xFFu || (agent_len != 0u && agent == NULL)) {
        return 0u;
    }
    /* Table 3-5 '80': "Mandatory", the Agent ID of '8B' (clause 3.7). */
    q.has_admin_from = agent_len != 0u;
    q.admin_from = (const uint8_t *)agent;
    q.admin_from_len = (uint8_t)agent_len;
    /* '82': "If not present in a request, a default value of 0x01 (RAM response) shall be assumed." */
    if (has_status && rfm) {
        q.has_content = true;
        q.content_len = 1u;
        q.content = URDOS_SCP82_CONTENT_RFM_RESPONSE;
    }
    /* '83': the four values of Table 3-5, X-Admin-Script-Status's of Amendment B in its order; "ok" is the default. */
    if (has_status && status != URDOS_SCP81_STATUS_OK && status < URDOS_SCP81_STATUS_COUNT) {
        q.has_status = true;
        q.status = (uint8_t)(status + 1u);
    }
    q.resume = resume;
    n = urdos_scp82_params_write(&q, out, cap, &ok);
    return ok ? n : 0u;
}

bool urdos_scp82_next_uri(const urdos_coap_message *m, uint8_t *out, size_t cap, size_t *len, bool *has_next)
{
    static const struct {
        uint16_t option;
        uint8_t tag;
    } kinds[2] = { { URDOS_COAP_OPTION_LOCATION_PATH, URDOS_SCP82_TAG_URI_PATH }, { URDOS_COAP_OPTION_LOCATION_QUERY, URDOS_SCP82_TAG_URI_QUERY } };
    size_t k;
    size_t at = 0u;

    *len = 0u;
    *has_next = m->location_paths != 0u || m->location_queries != 0u;
    for (k = 0u; k < 2u; k++) {
        size_t cursor = 0u;
        uint16_t number;
        const uint8_t *value;
        size_t n;

        while (urdos_coap_option_next(m, &cursor, &number, &value, &n)) {
            if (number != kinds[k].option) {
                continue;
            }
            /* Table 3-6: '8C' and '8D' are "1-n"; an empty Location-Path segment has no 'AC' form. */
            if (n == 0u || n > 0xFFu || !put(out, cap, &at, kinds[k].tag, value, n)) {
                *len = 0u;
                return false;
            }
        }
    }
    *len = at;
    return true;
}
