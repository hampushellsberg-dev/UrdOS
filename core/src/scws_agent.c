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
 * UrdOS: the Smartcard Web Server's card administration agent (OMA SCWS V1.2.1 clause 14.3; urdos/scws.h): the
 * triggering message of clause 14.3.2.4 merged with the configuration resources of clause 14.3.2.3 into the parameters
 * of an Administration Session (GP Amendment B v1.2 clause 3.2: "the SD implements the OMA SCWS administration agent";
 * the session itself is core/src/scp81.c), and the lightweight administration protocol of clause 14.3.1.
 */
#include "urdos/scws.h"

#include <string.h>

#include "internal.h"
#include "urdos/scp81.h"

/* A BER length of one to three octets (clause 14.3.2.9's "1,2 or 3"): the value's offset and length, false past `len`. */
typedef struct tlv {
    uint8_t tag;
    size_t at;   /* the value */
    size_t len;
    size_t next;
} tlv;

static bool tlv_read(const uint8_t *m, size_t len, size_t at, tlv *t)
{
    if (at + 2u > len) {
        return false;
    }
    /* The comprehension flag ignored. */
    t->tag = (uint8_t)(m[at] | 0x80u);
    size_t l = m[at + 1u];
    size_t p = at + 2u;
    if (l == 0x81u) {
        if (p + 1u > len) {
            return false;
        }
        l = m[p];
        p += 1u;
    } else if (l == 0x82u) {
        if (p + 2u > len) {
            return false;
        }
        l = ((size_t)m[p] << 8) | m[p + 1u];
        p += 2u;
    } else if (l > 0x7Fu) {
        return false;
    }
    if (l > len - p) {
        return false;
    }
    t->at = p;
    t->len = l;
    t->next = p + l;
    return true;
}

/* The child of a value with the tag; false when there is none or the value does not read. */
static bool child(const uint8_t *m, size_t at, size_t len, uint8_t tag, tlv *out, bool *broken)
{
    tlv t;
    size_t end = at + len;
    while (at < end) {
        if (!tlv_read(m, end, at, &t)) {
            *broken = true;
            return false;
        }
        if (t.tag == tag) {
            *out = t;
            return true;
        }
        at = t.next;
    }
    return false;
}

typedef struct writer {
    uint8_t *out;
    size_t cap;
    size_t at;
    bool full;
} writer;

static void emit(writer *w, const uint8_t *d, size_t n)
{
    if (w->full || n > w->cap - w->at) {
        w->full = true;
        return;
    }
    memcpy(&w->out[w->at], d, n);
    w->at += n;
}

/* A TLV whose value is written after it: the tag and a one-octet length the caller fills in. */
static size_t open_tlv(writer *w, uint8_t tag)
{
    uint8_t h[2] = { tag, 0u };
    emit(w, h, 2u);
    return w->at;
}

static void close_tlv(writer *w, size_t start)
{
    if (w->full) {
        return;
    }
    size_t n = w->at - start;
    if (n > 0x7Fu) {
        /* SCP81's '81' form takes one length octet per level (URDOS_SCWS_MERGED_MAX). */
        w->full = true;
        return;
    }
    w->out[start - 1u] = (uint8_t)n;
}

/* The three sources in their order of priority (clause 14.3.2.4): the trigger's '83', the named resource's, the default's. */
typedef struct source {
    const uint8_t *m;
    size_t at;
    size_t len;
    bool present;
} source;

/* A TLV of a level from the first source that has it, its tag written as the table has it; whether one was. */
static bool merge_one(writer *w, const uint8_t *const *m, source *src, uint8_t tag, bool *broken)
{
    for (int i = 0; i < 3; i++) {
        tlv t;
        if (src[i].present && child(m[i], src[i].at, src[i].len, tag, &t, broken)) {
            size_t start = open_tlv(w, tag);
            emit(w, &m[i][t.at], t.len);
            close_tlv(w, start);
            return true;
        }
    }
    return false;
}

urdos_scws_trigger_result urdos_scws_merge(const urdos_scws *s, const uint8_t *message, size_t len, uint8_t *out, size_t cap,
                                           size_t *out_len)
{
    tlv req, url, params;
    bool broken = false;
    /* A configuration resource longer than the merged form could carry is no use to the session. */
    uint8_t named[URDOS_SCWS_MERGED_MAX];
    uint8_t dflt[URDOS_SCWS_MERGED_MAX];
    size_t named_len = 0u, dflt_len = 0u;
    bool type_ok = false;

    if (!tlv_read(message, len, 0u, &req) || req.tag != URDOS_SCWS_TAG_REMOTE_ADMINISTRATION_REQUEST || req.next != len) {
        return URDOS_SCWS_TRIGGER_MALFORMED;
    }
    source src[3];
    const uint8_t *m[3] = { message, named, dflt };
    memset(src, 0, sizeof src);
    if (child(message, req.at, req.len, URDOS_SCWS_TAG_AGENT_CONFIGURATION, &params, &broken)) {
        src[0].at = params.at;
        src[0].len = params.len;
        src[0].present = true;
    }
    if (child(message, req.at, req.len, URDOS_SCWS_TAG_CONFIGURATION_RESOURCE_URL, &url, &broken)) {
        /* Clause 14.3.2.9.2: the URL of a configuration resource inside the SCWS. */
        if (!urdos_scws_resource_body(s, (const char *)&message[url.at], url.len, URDOS_SCWS_CONFIG_TYPE, named, sizeof named, &named_len,
                                      &type_ok) ||
            !type_ok) {
            return URDOS_SCWS_TRIGGER_NO_RESOURCE;
        }
    }
    if (broken) {
        return URDOS_SCWS_TRIGGER_MALFORMED;
    }
    /* A resource's body is a whole '83' (clause 14.3.2.3: "a complete ... structure (see 14.3.2.9.3)"). */
    tlv body;
    if (named_len != 0u) {
        if (!tlv_read(named, named_len, 0u, &body) || body.tag != URDOS_SCWS_TAG_AGENT_CONFIGURATION || body.next != named_len) {
            return URDOS_SCWS_TRIGGER_NO_RESOURCE;
        }
        src[1].at = body.at;
        src[1].len = body.len;
        src[1].present = true;
    }
    if (urdos_scws_resource_body(s, URDOS_SCWS_DEFAULT_RESOURCE, sizeof(URDOS_SCWS_DEFAULT_RESOURCE) - 1u, URDOS_SCWS_CONFIG_TYPE, dflt,
                                 sizeof dflt, &dflt_len, &type_ok) &&
        type_ok && tlv_read(dflt, dflt_len, 0u, &body) && body.tag == URDOS_SCWS_TAG_AGENT_CONFIGURATION && body.next == dflt_len) {
        src[2].at = body.at;
        src[2].len = body.len;
        src[2].present = true;
    }
    writer w = { out, cap, 0u, false };
    size_t r81 = open_tlv(&w, 0x81u);
    size_t r83 = open_tlv(&w, 0x83u);
    /* Clause 14.3.2.9: "These Tags SHALL be provided in the given order": '84', '85', '86', then '89' with '8A', '8B', '8C'. */
    static const uint8_t LEVEL[3] = { URDOS_SCWS_TAG_CONNECTION, URDOS_SCWS_TAG_SECURITY, URDOS_SCWS_TAG_RETRY_POLICY };
    for (size_t i = 0; i < sizeof LEVEL; i++) {
        (void)merge_one(&w, m, src, LEVEL[i], &broken);
    }
    source post[3];
    memset(post, 0, sizeof post);
    for (int i = 0; i < 3; i++) {
        tlv t;
        if (src[i].present && child(m[i], src[i].at, src[i].len, URDOS_SCWS_TAG_HTTP_POST, &t, &broken)) {
            post[i].at = t.at;
            post[i].len = t.len;
            post[i].present = true;
        }
    }
    if (post[0].present || post[1].present || post[2].present) {
        size_t r89 = open_tlv(&w, URDOS_SCWS_TAG_HTTP_POST);
        static const uint8_t POST[3] = { URDOS_SCWS_TAG_ADMINISTRATION_HOST, URDOS_SCWS_TAG_AGENT_ID, URDOS_SCWS_TAG_ADMINISTRATION_URI };
        for (size_t i = 0; i < sizeof POST; i++) {
            (void)merge_one(&w, m, post, POST[i], &broken);
        }
        close_tlv(&w, r89);
    }
    close_tlv(&w, r83);
    close_tlv(&w, r81);
    if (broken) {
        return URDOS_SCWS_TRIGGER_MALFORMED;
    }
    if (w.full) {
        return URDOS_SCWS_TRIGGER_TOO_LONG;
    }
    *out_len = w.at;
    return URDOS_SCWS_TRIGGER_OK;
}

urdos_scws_trigger_result urdos_scws_trigger(struct urdos_card *card, uint8_t domain, const uint8_t *message, size_t len)
{
    return urdos_scws_trigger_from(card, domain, message, len, NULL);
}

urdos_scws_trigger_result urdos_scws_trigger_from(struct urdos_card *card, uint8_t domain, const uint8_t *message, size_t len,
                                                  const urdos_scp81_origin *origin)
{
    urdos_scws s;
    urdos_scws_store store;
    uint8_t merged[URDOS_SCWS_MERGED_MAX];
    size_t n = 0u;
    if (!urdos_scws_card(card, &s, &store)) {
        return URDOS_SCWS_TRIGGER_NO_RESOURCE;
    }
    urdos_scws_trigger_result r = urdos_scws_merge(&s, message, len, merged, sizeof merged, &n);
    if (r != URDOS_SCWS_TRIGGER_OK) {
        return r;
    }
    return (urdos_scp81_trigger_scws_from(card, domain, merged, (uint16_t)n, origin) == URDOS_SCP81_TAKEN) ? URDOS_SCWS_TRIGGER_OK
                                                                                                         : URDOS_SCWS_TRIGGER_MALFORMED;
}

size_t urdos_scws_ota(struct urdos_card *card, uint8_t domain, const uint8_t *data, size_t len, uint8_t *response, size_t cap)
{
    return urdos_scws_ota_from(card, domain, NULL, data, len, response, cap);
}

size_t urdos_scws_ota_from(struct urdos_card *card, uint8_t domain, const urdos_scp81_origin *origin, const uint8_t *data, size_t len,
                           uint8_t *response, size_t cap)
{
    if (len == 0u) {
        return 0u;
    }
    if ((data[0] | 0x80u) == URDOS_SCWS_TAG_REMOTE_ADMINISTRATION_REQUEST) {
        /* Clause 14.3.2.4.1: the trigger; the PoR says it was well formed, the session answers by itself. */
        (void)urdos_scws_trigger_from(card, domain, data, len, origin);
        return 0u;
    }
    /* Clause 14.3.1: "The secure data field shall contain the proof of execution that is the HTTP response". */
    urdos_scws_request rq;
    urdos_scws s;
    urdos_scws_store store;
    urdos_scws_read read = urdos_scws_read_request(data, len, &rq);
    size_t body_len = rq.has_length ? rq.content_length : 0u;
    if (read != URDOS_SCWS_READ_OK || rq.chunked || body_len > len - rq.head_len) {
        return urdos_scws_status_only((uint16_t)(read == URDOS_SCWS_READ_LONG_URI ? 414u : read == URDOS_SCWS_READ_VERSION ? 505u : 400u), response, cap);
    }
    if (!urdos_scws_card(card, &s, &store)) {
        return urdos_scws_status_only(503u, response, cap);
    }
    urdos_scws_call call = { URDOS_SCWS_VIA_ADMIN, domain, true, &rq, &data[rq.head_len], body_len };
    urdos_scws_response out = { response, cap, 0u, false, false, 0u, 0u };
    urdos_scws_result res = urdos_scws_serve(&s, &call, &out);
    (void)res;
    return out.overflow ? urdos_scws_status_only(500u, response, cap) : out.len;
}
