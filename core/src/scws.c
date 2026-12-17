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
 * UrdOS: the Smartcard Web Server, OMA SCWS V1.2.1 (urdos/scws.h): its store of records, the administration commands of
 * clause 14.1, the responses of clause 14.2, the security processing of clauses 6.1, 11 and 14.1.6.2 to 14.1.6.8, and the
 * static resources of clauses 9 and 14.1.1 to 14.1.5. The HTTP reader is core/src/scws_http.c.
 */
#include "urdos/scws.h"

#include <string.h>

/* ---- tables ---- */

const char *urdos_scws_method_text(urdos_scws_method m)
{
    switch (m) {
#define URDOS_SCWS_METHOD_TEXT(name, text, support, body) \
    case URDOS_SCWS_M_##name:                             \
        return text;
        URDOS_SCWS_METHOD_TABLE(URDOS_SCWS_METHOD_TEXT)
#undef URDOS_SCWS_METHOD_TEXT
    default:
        return NULL;
    }
}

bool urdos_scws_method_supported(urdos_scws_method m)
{
    switch (m) {
#define URDOS_SCWS_METHOD_SUPPORT(name, text, support, body) \
    case URDOS_SCWS_M_##name:                                \
        return support;
        URDOS_SCWS_METHOD_TABLE(URDOS_SCWS_METHOD_SUPPORT)
#undef URDOS_SCWS_METHOD_SUPPORT
    default:
        return false;
    }
}

const char *urdos_scws_error_text(urdos_scws_error e)
{
    switch (e) {
#define URDOS_SCWS_ERROR_TEXT(code, name, text, context) \
    case URDOS_SCWS_E_##name:                            \
        return text;
        URDOS_SCWS_ERROR_TABLE(URDOS_SCWS_ERROR_TEXT)
#undef URDOS_SCWS_ERROR_TEXT
    default:
        return NULL;
    }
}

const char *urdos_scws_reason(uint16_t status)
{
    switch (status) {
#define URDOS_SCWS_STATUS_TEXT(code, reason) \
    case code:                               \
        return reason;
        URDOS_SCWS_STATUS_TABLE(URDOS_SCWS_STATUS_TEXT)
#undef URDOS_SCWS_STATUS_TEXT
    default:
        return NULL;
    }
}

/* ---- the store ---- */

/* The store's header: "SCWS" and a version octet. */
static const uint8_t MAGIC[5] = { 'S', 'C', 'W', 'S', 1u };
#define STRINGS_MAX 6u

typedef struct rec {
    uint32_t at;
    uint16_t len;
    uint8_t kind, slot, owner, flags;
    uint8_t count;               /* strings read */
    uint32_t off[STRINGS_MAX];   /* each string's first octet in the store */
    uint8_t slen[STRINGS_MAX];
    uint32_t body;               /* where what follows the strings begins */
} rec;

static uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

bool urdos_scws_init(const urdos_scws_store *store)
{
    uint8_t head[sizeof MAGIC];
    uint32_t size = store->size(store->context);
    if (size == 0u) {
        return store->resize(store->context, sizeof MAGIC) && store->write(store->context, 0u, MAGIC, sizeof MAGIC);
    }
    return size >= sizeof MAGIC && store->read(store->context, 0u, head, sizeof head) && memcmp(head, MAGIC, sizeof MAGIC) == 0;
}

/* The record at `at`, its strings located; false when the store is damaged there. */
static bool rec_read(const urdos_scws_store *st, uint32_t at, uint32_t size, rec *r)
{
    uint8_t head[URDOS_SCWS_RECORD_HEAD];
    if (at + URDOS_SCWS_RECORD_HEAD > size || !st->read(st->context, at, head, sizeof head)) {
        return false;
    }
    r->at = at;
    r->kind = head[0];
    r->slot = head[1];
    r->owner = head[2];
    r->flags = head[3];
    r->len = be16(&head[4]);
    if (r->len < URDOS_SCWS_RECORD_HEAD || at + r->len > size) {
        return false;
    }
    uint32_t p = at + URDOS_SCWS_RECORD_HEAD;
    uint32_t end = at + r->len;
    uint8_t n = (uint8_t)((r->kind == URDOS_SCWS_R_RESOURCE) ? 6u : (r->kind == URDOS_SCWS_R_AGENT) ? 1u : 3u);
    r->count = 0;
    for (uint8_t i = 0; i < n && p < end; i++) {
        uint8_t l;
        if (!st->read(st->context, p, &l, 1u) || p + 1u + l > end) {
            return false;
        }
        r->off[i] = p + 1u;
        r->slen[i] = l;
        r->count++;
        p += 1u + l;
    }
    r->body = p;
    return true;
}

/* String i of a record into out (NUL ended); its length, or -1 when the record has no such string. */
static int rec_str(const urdos_scws_store *st, const rec *r, uint8_t i, char *out, size_t cap)
{
    if (i >= r->count || r->slen[i] + 1u > cap || !st->read(st->context, r->off[i], (uint8_t *)out, r->slen[i])) {
        return -1;
    }
    out[r->slen[i]] = '\0';
    return r->slen[i];
}

static bool rec_str_is(const urdos_scws_store *st, const rec *r, uint8_t i, const char *v, size_t vlen)
{
    char buf[256];
    int l = rec_str(st, r, i, buf, sizeof buf);
    return l >= 0 && (size_t)l == vlen && memcmp(buf, v, vlen) == 0;
}

/* The walk over every record; `next` false at the end or at damage. */
static bool rec_next(const urdos_scws_store *st, rec *r, bool first)
{
    uint32_t size = st->size(st->context);
    uint32_t at = first ? (uint32_t)sizeof MAGIC : r->at + r->len;
    if (at >= size) {
        return false;
    }
    return rec_read(st, at, size, r);
}

/* The first record of a kind and slot whose string `i` is v (i 0xFF: any). */
static bool rec_find(const urdos_scws_store *st, uint8_t kind, uint8_t slot, uint8_t i, const char *v, size_t vlen, rec *r)
{
    for (bool ok = rec_next(st, r, true); ok; ok = rec_next(st, r, false)) {
        if (r->kind == kind && r->slot == slot && (i == 0xFFu || rec_str_is(st, r, i, v, vlen))) {
            return true;
        }
    }
    return false;
}

/* A record removed: what follows moves down over it, the store shrinks. */
static bool rec_remove(const urdos_scws_store *st, const rec *r)
{
    uint32_t size = st->size(st->context);
    uint8_t chunk[64];
    for (uint32_t from = r->at + r->len; from < size;) {
        uint32_t n = (size - from < sizeof chunk) ? size - from : (uint32_t)sizeof chunk;
        if (!st->read(st->context, from, chunk, n) || !st->write(st->context, from - r->len, chunk, n)) {
            return false;
        }
        from += n;
    }
    return st->resize(st->context, size - r->len);
}

/* A record's octets built: head, strings, body. */
typedef struct build {
    uint8_t kind, slot, owner, flags;
    uint8_t count;
    const uint8_t *s[STRINGS_MAX];
    uint8_t l[STRINGS_MAX];
    const uint8_t *body;
    uint32_t body_len;
} build;

static uint32_t build_len(const build *b)
{
    uint32_t n = URDOS_SCWS_RECORD_HEAD + b->body_len;
    for (uint8_t i = 0; i < b->count; i++) {
        n += 1u + b->l[i];
    }
    return n;
}

static bool build_write(const urdos_scws_store *st, uint32_t at, const build *b)
{
    uint32_t len = build_len(b);
    uint8_t head[URDOS_SCWS_RECORD_HEAD] = { b->kind, b->slot, b->owner, b->flags, (uint8_t)(len >> 8), (uint8_t)len };
    if (!st->write(st->context, at, head, sizeof head)) {
        return false;
    }
    at += URDOS_SCWS_RECORD_HEAD;
    for (uint8_t i = 0; i < b->count; i++) {
        if (!st->write(st->context, at, &b->l[i], 1u) || (b->l[i] != 0u && !st->write(st->context, at + 1u, b->s[i], b->l[i]))) {
            return false;
        }
        at += 1u + b->l[i];
    }
    return b->body_len == 0u || st->write(st->context, at, b->body, b->body_len);
}

static void build_str(build *b, const void *s, size_t l)
{
    b->s[b->count] = (const uint8_t *)s;
    b->l[b->count] = (uint8_t)l;
    b->count++;
}

/* ---- Granted Memory (clause 3.2) ---- */

uint32_t urdos_scws_used(const urdos_scws *s, uint8_t owner)
{
    rec r;
    uint32_t used = 0;
    for (bool ok = rec_next(s->store, &r, true); ok; ok = rec_next(s->store, &r, false)) {
        if (r.slot == s->slot && r.owner == owner && r.kind != URDOS_SCWS_R_AGENT && r.kind != URDOS_SCWS_R_CONFIG) {
            used += r.len;
        }
    }
    return used;
}

static uint32_t granted(const urdos_scws *s, uint8_t owner)
{
    rec r;
    for (bool ok = rec_next(s->store, &r, true); ok; ok = rec_next(s->store, &r, false)) {
        uint8_t v[4];
        if (r.kind == URDOS_SCWS_R_AGENT && r.slot == s->slot && r.owner == owner && r.count == 1u && r.slen[0] == 4u &&
            s->store->read(s->store->context, r.off[0], v, 4u)) {
            return ((uint32_t)v[0] << 24) | ((uint32_t)v[1] << 16) | ((uint32_t)v[2] << 8) | v[3];
        }
    }
    return s->share;
}

uint32_t urdos_scws_free(const urdos_scws *s, uint8_t owner)
{
    uint32_t g = granted(s, owner);
    uint32_t u = urdos_scws_used(s, owner);
    return (u >= g) ? 0u : g - u;
}

/* A new record of `len` octets for `owner`, given back `returned` octets of one it replaces: within Granted Memory and the store. */
static bool fits(const urdos_scws *s, uint8_t owner, uint32_t len, uint32_t returned)
{
    uint32_t f = urdos_scws_free(s, owner) + returned;
    return len <= f && s->store->size(s->store->context) + len <= URDOS_SCWS_STORE_MOST + returned;
}

static bool append(const urdos_scws *s, const build *b)
{
    uint32_t size = s->store->size(s->store->context);
    uint32_t len = build_len(b);
    if (len > 0xFFFFu || size + len > URDOS_SCWS_STORE_MOST) {
        return false;
    }
    if (!s->store->resize(s->store->context, size + len)) {
        return false;
    }
    return build_write(s->store, size, b);
}

bool urdos_scws_grant(const urdos_scws *s, uint8_t owner, uint32_t octets)
{
    rec r;
    for (bool ok = rec_next(s->store, &r, true); ok; ok = rec_next(s->store, &r, false)) {
        if (r.kind == URDOS_SCWS_R_AGENT && r.slot == s->slot && r.owner == owner) {
            if (!rec_remove(s->store, &r)) {
                return false;
            }
            break;
        }
    }
    uint8_t v[4] = { (uint8_t)(octets >> 24), (uint8_t)(octets >> 16), (uint8_t)(octets >> 8), (uint8_t)octets };
    build b = { URDOS_SCWS_R_AGENT, s->slot, owner, 0, 0, { 0 }, { 0 }, NULL, 0 };
    build_str(&b, v, 4u);
    return append(s, &b);
}

bool urdos_scws_drop_slot(const urdos_scws_store *store, uint8_t slot)
{
    rec r;
    /* Bounded: each pass removes one record or ends; the store holds fewer than 0xFFFF / 6 records. */
    for (uint32_t n = 0; n < URDOS_SCWS_STORE_MOST / URDOS_SCWS_RECORD_HEAD; n++) {
        bool found = false;
        for (bool ok = rec_next(store, &r, true); ok; ok = rec_next(store, &r, false)) {
            if (r.slot == slot) {
                found = true;
                break;
            }
        }
        if (!found) {
            return true;
        }
        if (!rec_remove(store, &r)) {
            return false;
        }
    }
    return false;
}

/* ---- the configuration (clause 14.1.6.1) ---- */

bool urdos_scws_config_get(const urdos_scws *s, urdos_scws_config *c)
{
    rec r;
    memset(c, 0, sizeof *c);
    c->http = true;
    if (!rec_find(s->store, URDOS_SCWS_R_CONFIG, s->slot, 0xFFu, NULL, 0, &r)) {
        return true;
    }
    uint8_t v[3];
    char uri[256];
    if (r.count < 2u || r.slen[0] != 3u || !s->store->read(s->store->context, r.off[0], v, 3u)) {
        return false;
    }
    c->http = (v[0] & 1u) != 0u;
    c->https = (v[0] & 2u) != 0u;
    c->etag = be16(&v[1]);
    int l = rec_str(s->store, &r, 1u, uri, sizeof uri);
    if (l < 0 || (size_t)l >= sizeof c->uri) {
        return false;
    }
    memcpy(c->uri, uri, (size_t)l);
    c->uri_len = (uint8_t)l;
    return true;
}

static bool config_put(const urdos_scws *s, const urdos_scws_config *c)
{
    rec r;
    if (rec_find(s->store, URDOS_SCWS_R_CONFIG, s->slot, 0xFFu, NULL, 0, &r) && !rec_remove(s->store, &r)) {
        return false;
    }
    uint8_t v[3] = { (uint8_t)((c->http ? 1u : 0u) | (c->https ? 2u : 0u)), (uint8_t)(c->etag >> 8), (uint8_t)c->etag };
    build b = { URDOS_SCWS_R_CONFIG, s->slot, URDOS_SCWS_ISSUER, 0, 0, { 0 }, { 0 }, NULL, 0 };
    build_str(&b, v, 3u);
    build_str(&b, c->uri, c->uri_len);
    return append(s, &b);
}

/* ---- matching (clauses 6.2.1, 6.3.1, 14.1.6.3, 14.1.6.9) ---- */

static int hexval(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* RFC 3986 clause 2.3: ALPHA / DIGIT / "-" / "." / "_" / "~" (the successor of RFC 2396's unreserved set). */
static bool unreserved(int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
}

/* The next character of a path for comparison: a "%" HEX HEX of an unreserved octet is that octet (clause 6.2.1). */
static int path_char(const char *p, size_t len, size_t *i, bool *escaped)
{
    *escaped = false;
    if (p[*i] == '%' && *i + 2u < len) {
        int h = hexval(p[*i + 1u]);
        int l = hexval(p[*i + 2u]);
        if (h >= 0 && l >= 0) {
            int v = (h << 4) | l;
            *i += 3u;
            if (unreserved(v)) {
                return v;
            }
            *escaped = true;
            return v;
        }
    }
    return (unsigned char)p[(*i)++];
}

bool urdos_scws_path_equal(const char *a, size_t a_len, const char *b, size_t b_len)
{
    size_t i = 0, j = 0;
    while (i < a_len && j < b_len) {
        bool ea, eb;
        int ca = path_char(a, a_len, &i, &ea);
        int cb = path_char(b, b_len, &j, &eb);
        if (ca != cb || ea != eb) {
            return false;
        }
    }
    return i == a_len && j == b_len;
}

bool urdos_scws_pattern_matches(const char *pattern, size_t pattern_len, const char *path, size_t path_len, size_t *depth)
{
    if (pattern_len >= 2u && pattern[0] == '/' && pattern[pattern_len - 2u] == '/' && pattern[pattern_len - 1u] == '*') {
        /* A slash and an asterisk at the end: every path under the prefix (clause 14.1.6.3, "URI sub-tree protection"). */
        size_t prefix = pattern_len - 1u;
        if (path_len >= prefix && urdos_scws_path_equal(pattern, prefix, path, prefix)) {
            *depth = prefix;
            return true;
        }
        return false;
    }
    if (urdos_scws_path_equal(pattern, pattern_len, path, path_len)) {
        *depth = 0xFFFFu; /* an exact match is closer than any prefix */
        return true;
    }
    return false;
}

/* ---- ownership ---- */

/* The first segment of a path: its length with both slashes ("/a/"), 0 when the path is "/" or a file under it. */
static size_t top_dir(const char *path, size_t len)
{
    for (size_t i = 1; i < len; i++) {
        if (path[i] == '/') {
            return i + 1u;
        }
    }
    return 0;
}

static bool is_text(const char *a, size_t al, const char *b)
{
    return al == strlen(b) && memcmp(a, b, al) == 0;
}

/* The owner of a path: the issuer's for "/" and its files, "/config/", "/scws-admin-agent/"; else whoever first created in the directory. */
static uint8_t owner_of(const urdos_scws *s, const char *path, size_t len, uint8_t asking)
{
    size_t top = top_dir(path, len);
    if (top == 0u || is_text(path, top, "/config/") || is_text(path, top, "/scws-admin-agent/") || is_text(path, top, "/SCWS/")) {
        return URDOS_SCWS_ISSUER;
    }
    rec r;
    for (bool ok = rec_next(s->store, &r, true); ok; ok = rec_next(s->store, &r, false)) {
        if (r.slot != s->slot) {
            continue;
        }
        /* The path is a resource's string 1 (after its ETag), a link's string 0, a mapping's string 1. */
        uint8_t i = (uint8_t)((r.kind == URDOS_SCWS_R_RESOURCE || r.kind == URDOS_SCWS_R_MAP) ? 1u : (r.kind == URDOS_SCWS_R_PROTECT) ? 0u : 0xFFu);
        char buf[256];
        int l = (i == 0xFFu) ? -1 : rec_str(s->store, &r, i, buf, sizeof buf);
        if (l >= (int)top && urdos_scws_path_equal(buf, top, path, top)) {
            return r.owner;
        }
    }
    return asking;
}

static bool may_touch(const urdos_scws *s, const urdos_scws_call *call, const char *path, size_t len)
{
    if (call->via != URDOS_SCWS_VIA_ADMIN || !call->full_protocol) {
        return true;
    }
    return owner_of(s, path, len, call->owner) == call->owner;
}

/* ---- responses ---- */

static void put(urdos_scws_response *rsp, const void *data, size_t len)
{
    if (rsp->overflow || len > rsp->cap - rsp->len) {
        rsp->overflow = true;
        return;
    }
    memcpy(&rsp->out[rsp->len], data, len);
    rsp->len += len;
}

static void puts_(urdos_scws_response *rsp, const char *t) { put(rsp, t, strlen(t)); }

static void putu(urdos_scws_response *rsp, uint32_t v)
{
    char d[10];
    size_t n = 0;
    do {
        d[n++] = (char)('0' + v % 10u);
        v /= 10u;
    } while (v != 0u && n < sizeof d);
    while (n > 0u) {
        put(rsp, &d[--n], 1u);
    }
}

static void status_line(urdos_scws_response *rsp, uint16_t status)
{
    rsp->len = 0;
    rsp->overflow = false;
    puts_(rsp, "HTTP/1.1 ");
    putu(rsp, status);
    puts_(rsp, " ");
    puts_(rsp, urdos_scws_reason(status));
    /* Clause 9.5.2: a server without persistent connections sends "close" in every response. */
    puts_(rsp, "\r\nConnection: close\r\n");
}

static void header(urdos_scws_response *rsp, const char *name, const char *v, size_t l)
{
    puts_(rsp, name);
    puts_(rsp, ": ");
    put(rsp, v, l);
    puts_(rsp, "\r\n");
}

static urdos_scws_result plain(urdos_scws_response *rsp, uint16_t status)
{
    status_line(rsp, status);
    if (status == 405u) {
        /* RFC 2616 clause 10.4.6: "The response MUST include an Allow header containing a list of valid methods". */
        puts_(rsp, "Allow: OPTIONS, GET, HEAD, POST, PUT, DELETE, TRACE\r\n");
    }
    puts_(rsp, "Content-Length: 0\r\n\r\n");
    urdos_scws_result res = { status, 0, URDOS_SCWS_OK };
    return res;
}

static void etag_text(uint16_t e, char out[7])
{
    static const char hex[] = "0123456789ABCDEF";
    out[0] = '"';
    for (int i = 0; i < 4; i++) {
        out[1 + i] = hex[((unsigned)e >> (12u - 4u * (unsigned)i)) & 0xFu]; /* unsigned shift (-Wsign-conversion under the sanitizers) */
    }
    out[5] = '"';
    out[6] = '\0';
}

/* Whether an If-Match or If-None-Match list names the tag: "*", or an entity-tag quoted or as clause 9.5.1's example has it. */
static bool etag_listed(const char *v, size_t len, uint16_t e)
{
    char q[7];
    etag_text(e, q);
    size_t i = 0;
    while (i < len) {
        while (i < len && (v[i] == ' ' || v[i] == ',' || v[i] == '\t')) {
            i++;
        }
        size_t start = i;
        while (i < len && v[i] != ',') {
            i++;
        }
        size_t end = i;
        while (end > start && (v[end - 1u] == ' ' || v[end - 1u] == '\t')) {
            end--;
        }
        size_t n = end - start;
        if ((n == 1u && v[start] == '*') || (n == 6u && memcmp(&v[start], q, 6u) == 0) ||
            (n == 8u && memcmp(&v[start], "W/", 2u) == 0 && memcmp(&v[start + 2u], q, 6u) == 0) ||
            (n == 4u && memcmp(&v[start], &q[1], 4u) == 0)) {
            return true;
        }
    }
    return false;
}

/* ---- security processing (clauses 6.1, 11, 14.1.6.2, 14.1.6.3) ---- */

/* The protection set whose link is closest above the path, its record in `ps`; false: free access. */
static bool protection_of(const urdos_scws *s, const char *path, size_t len, rec *ps)
{
    rec r;
    size_t best = 0;
    bool found = false;
    char psid[64];
    int psid_len = 0;
    for (bool ok = rec_next(s->store, &r, true); ok; ok = rec_next(s->store, &r, false)) {
        char uri[256];
        int l;
        size_t depth;
        if (r.kind != URDOS_SCWS_R_PROTECT || r.slot != s->slot || (l = rec_str(s->store, &r, 0u, uri, sizeof uri)) < 0 ||
            !urdos_scws_pattern_matches(uri, (size_t)l, path, len, &depth) || (found && depth <= best)) {
            continue;
        }
        int pl = rec_str(s->store, &r, 1u, psid, sizeof psid);
        if (pl < 0) {
            continue;
        }
        best = depth;
        found = true;
        psid_len = pl;
    }
    return found && rec_find(s->store, URDOS_SCWS_R_PSET, s->slot, 0u, psid, (size_t)psid_len, ps);
}

/* Constant time over the longer of the two. */
static bool same_secret(const uint8_t *a, size_t al, const uint8_t *b, size_t bl)
{
    size_t n = (al > bl) ? al : bl;
    uint8_t d = (uint8_t)(al != bl);
    for (size_t i = 0; i < n; i++) {
        d |= (uint8_t)((i < al ? a[i] : 0u) ^ (i < bl ? b[i] : 0u));
    }
    return d == 0u;
}

/* RFC 2617 clause 2: "Basic" base64(user-ID ":" password), the user a member of the set with that password. */
static bool basic_user_ok(const urdos_scws *s, const urdos_scws_request *rq, const rec *ps)
{
    size_t vl;
    const char *v = urdos_scws_header_value(rq, URDOS_SCWS_H_AUTHORIZATION, &vl);
    uint8_t cred[2u * URDOS_SCWS_ID_MAX + 2u];
    size_t cl;
    if (v == NULL || vl < 6u || !(memcmp(v, "Basic ", 6u) == 0 || memcmp(v, "basic ", 6u) == 0)) {
        return false;
    }
    size_t i = 6u;
    while (i < vl && v[i] == ' ') {
        i++;
    }
    if (!urdos_scws_base64_decode(&v[i], vl - i, cred, sizeof cred, &cl)) {
        return false;
    }
    const uint8_t *colon = memchr(cred, ':', cl);
    if (colon == NULL) {
        return false;
    }
    size_t ul = (size_t)(colon - cred);
    char psid[64];
    int pl = rec_str(s->store, ps, 0u, psid, sizeof psid);
    rec m, u;
    bool member = false;
    for (bool ok = rec_next(s->store, &m, true); ok && pl >= 0; ok = rec_next(s->store, &m, false)) {
        if (m.kind == URDOS_SCWS_R_MEMBER && m.slot == s->slot && rec_str_is(s->store, &m, 0u, (const char *)cred, ul) &&
            rec_str_is(s->store, &m, 1u, psid, (size_t)pl)) {
            member = true;
            break;
        }
    }
    char pwd[64];
    int pwl;
    bool ok = member && rec_find(s->store, URDOS_SCWS_R_USER, s->slot, 0u, (const char *)cred, ul, &u) &&
              (pwl = rec_str(s->store, &u, 1u, pwd, sizeof pwd)) >= 0 &&
              same_secret((const uint8_t *)pwd, (size_t)pwl, colon + 1, cl - ul - 1u);
    memset(cred, 0, sizeof cred);
    memset(pwd, 0, sizeof pwd);
    return ok;
}

/*
 * Clause 6.1's security processing for a request of the terminal: 0 when it may go on, else the status sent. A set of
 * protocol "admin" is the remote administration server's alone (clause 14.1.6.2); "https" asked over http is 403 while
 * HTTPS is off, else a 301 to the same path on port 4116; a realm asks for a member's Basic credentials (401).
 */
static uint16_t security(const urdos_scws *s, const urdos_scws_call *call, const char *path, size_t len, urdos_scws_response *rsp)
{
    rec ps;
    if (call->via == URDOS_SCWS_VIA_ADMIN || !protection_of(s, path, len, &ps)) {
        return 0;
    }
    uint8_t pa[2] = { 0, 0 };
    char realm[64];
    int rl = rec_str(s->store, &ps, 2u, realm, sizeof realm);
    if (ps.count < 3u || ps.slen[1] != 2u || !s->store->read(s->store->context, ps.off[1], pa, 2u) || rl < 0) {
        plain(rsp, 500u);
        return 500u;
    }
    if (pa[0] == URDOS_SCWS_P_ADMIN) {
        plain(rsp, 403u);
        return 403u;
    }
    if (pa[0] == URDOS_SCWS_P_HTTPS && call->via != URDOS_SCWS_VIA_HTTPS) {
        urdos_scws_config c;
        if (!urdos_scws_config_get(s, &c) || !c.https) {
            plain(rsp, 403u);
            return 403u;
        }
        status_line(rsp, 301u);
        puts_(rsp, "Location: https://127.0.0.1:4116");
        put(rsp, path, len);
        puts_(rsp, "\r\nContent-Length: 0\r\n\r\n");
        return 301u;
    }
    if (rl > 0 && !basic_user_ok(s, call->rq, &ps)) {
        status_line(rsp, 401u);
        /* RFC 2617 clause 2: challenge = "Basic" realm; the realm a quoted-string (its '"' and '\' escaped, RFC 2616 2.2). */
        puts_(rsp, "WWW-Authenticate: Basic realm=\"");
        for (int i = 0; i < rl; i++) {
            if (realm[i] == '"' || realm[i] == '\\') {
                puts_(rsp, "\\");
            }
            put(rsp, &realm[i], 1u);
        }
        puts_(rsp, "\"\r\nContent-Length: 0\r\n\r\n");
        return 401u;
    }
    return 0;
}

/* ---- resources (clauses 9.2, 9.5.1, 14.1.1 to 14.1.5) ---- */

static bool resource_find(const urdos_scws *s, const char *path, size_t len, rec *r)
{
    char buf[256];
    for (bool ok = rec_next(s->store, r, true); ok; ok = rec_next(s->store, r, false)) {
        int l;
        if (r->kind == URDOS_SCWS_R_RESOURCE && r->slot == s->slot && (l = rec_str(s->store, r, 1u, buf, sizeof buf)) >= 0 &&
            urdos_scws_path_equal(buf, (size_t)l, path, len)) {
            return true;
        }
    }
    return false;
}

/* The stored header fields of clause 14.1.1, by the string they are in. */
static const char *const STORED[4] = { "Content-Type", "Content-Encoding", "Content-Language", "Cache-Control" };

static urdos_scws_result get_resource(const urdos_scws *s, const urdos_scws_call *call, const char *path, size_t len,
                                      urdos_scws_response *rsp)
{
    rec r;
    uint8_t e[2];
    if (!resource_find(s, path, len, &r) || r.count < 6u || r.slen[0] != 2u || !s->store->read(s->store->context, r.off[0], e, 2u)) {
        return plain(rsp, 404u);
    }
    uint16_t etag = be16(e);
    size_t vl;
    const char *v = urdos_scws_header_value(call->rq, URDOS_SCWS_H_IF_MATCH, &vl);
    if (v != NULL && !etag_listed(v, vl, etag)) {
        return plain(rsp, 412u);
    }
    v = urdos_scws_header_value(call->rq, URDOS_SCWS_H_IF_NONE_MATCH, &vl);
    char q[7];
    etag_text(etag, q);
    if (v != NULL && etag_listed(v, vl, etag)) {
        /* RFC 2616 clause 14.26: for GET and HEAD, 304 with the ETag. */
        status_line(rsp, 304u);
        header(rsp, "ETag", q, 6u);
        puts_(rsp, "Content-Length: 0\r\n\r\n");
        urdos_scws_result res = { 304u, 0, URDOS_SCWS_OK };
        return res;
    }
    status_line(rsp, 200u);
    for (uint8_t i = 0; i < 4u; i++) {
        char hv[256];
        int hl = rec_str(s->store, &r, (uint8_t)(2u + i), hv, sizeof hv);
        if (hl > 0) {
            header(rsp, STORED[i], hv, (size_t)hl);
        }
    }
    header(rsp, "ETag", q, 6u);
    uint32_t body = r.at + r.len - r.body;
    puts_(rsp, "Content-Length: ");
    putu(rsp, body);
    puts_(rsp, "\r\n\r\n");
    if (call->rq->method == URDOS_SCWS_M_GET) {
        /* Clause 14.1.5: HEAD sends no message-body. */
        if (rsp->defer) {
            rsp->body_at = r.body;
            rsp->body_len = body;
        } else if (body > rsp->cap - rsp->len) {
            rsp->overflow = true;
        } else if (!s->store->read(s->store->context, r.body, &rsp->out[rsp->len], body)) {
            return plain(rsp, 500u);
        } else {
            rsp->len += body;
        }
    }
    urdos_scws_result res = { 200u, 0, URDOS_SCWS_OK };
    return res;
}

static bool absolute_path(const char *p, size_t l) { return l >= 1u && l <= URDOS_SCWS_PATH_MAX && p[0] == '/'; }

/* Clause 14.1.1: PUT stores the page and its Content-Type, Content-Encoding, Content-Language and Cache-Control. */
static urdos_scws_result put_resource(const urdos_scws *s, const urdos_scws_call *call, const char *path, size_t len,
                                      urdos_scws_response *rsp)
{
    const urdos_scws_request *rq = call->rq;
    if (!absolute_path(path, len) || path[len - 1u] == '/') {
        return plain(rsp, 400u);
    }
    if (!rq->has_length && !rq->chunked) {
        /* "The entity-header-field "Content-Length" must be used." */
        return plain(rsp, 411u);
    }
    if (!may_touch(s, call, path, len)) {
        return plain(rsp, 403u);
    }
    build b = { URDOS_SCWS_R_RESOURCE, s->slot, 0, 0, 0, { 0 }, { 0 }, call->body, (uint32_t)call->body_len };
    b.owner = owner_of(s, path, len, call->owner);
    urdos_scws_config c;
    if (!urdos_scws_config_get(s, &c)) {
        return plain(rsp, 500u);
    }
    c.etag = (uint16_t)(c.etag + 1u);
    uint8_t e[2] = { (uint8_t)(c.etag >> 8), (uint8_t)c.etag };
    build_str(&b, e, 2u);
    build_str(&b, path, len);
    static const urdos_scws_header H[4] = { URDOS_SCWS_H_CONTENT_TYPE, URDOS_SCWS_H_CONTENT_ENCODING, URDOS_SCWS_H_CONTENT_LANGUAGE,
                                           URDOS_SCWS_H_CACHE_CONTROL };
    for (uint8_t i = 0; i < 4u; i++) {
        size_t vl = 0;
        const char *v = urdos_scws_header_value(rq, H[i], &vl);
        if (v != NULL && vl > URDOS_SCWS_HEADER_VALUE_MAX) {
            return plain(rsp, 400u);
        }
        build_str(&b, v, (v == NULL) ? 0u : vl);
    }
    rec old;
    bool replacing = resource_find(s, path, len, &old);
    uint32_t returned = (replacing && old.owner == b.owner) ? old.len : 0u;
    if (build_len(&b) > 0xFFFFu || !fits(s, b.owner, build_len(&b), returned)) {
        /* Clause 14.2.1: "If the PUT HTTP command can not be performed because the card memory is full, ... 590". */
        return plain(rsp, 590u);
    }
    /* The new page first: a store that cannot grow leaves the old one as it was. Then the old one, found again (it is first). */
    if (!append(s, &b) || (replacing && (!resource_find(s, path, len, &old) || !rec_remove(s->store, &old))) || !config_put(s, &c)) {
        return plain(rsp, 590u);
    }
    /* RFC 2616 clause 9.6: 201 for a new resource, 200 or 204 for a modified one. */
    return plain(rsp, replacing ? 204u : 201u);
}

/* Clause 14.1.2: a page, or a directory (a path ending in '/') with everything under it. */
static urdos_scws_result delete_resource(const urdos_scws *s, const urdos_scws_call *call, const char *path, size_t len,
                                         urdos_scws_response *rsp)
{
    if (!absolute_path(path, len)) {
        return plain(rsp, 400u);
    }
    if (!may_touch(s, call, path, len)) {
        return plain(rsp, 403u);
    }
    bool directory = path[len - 1u] == '/';
    uint32_t removed = 0;
    for (uint32_t n = 0; n < URDOS_SCWS_STORE_MOST / URDOS_SCWS_RECORD_HEAD; n++) {
        rec r;
        bool found = false;
        char buf[256];
        for (bool ok = rec_next(s->store, &r, true); ok; ok = rec_next(s->store, &r, false)) {
            int l;
            if (r.kind != URDOS_SCWS_R_RESOURCE || r.slot != s->slot || (l = rec_str(s->store, &r, 1u, buf, sizeof buf)) < 0) {
                continue;
            }
            if (directory ? ((size_t)l >= len && urdos_scws_path_equal(buf, len, path, len)) : urdos_scws_path_equal(buf, (size_t)l, path, len)) {
                found = true;
                break;
            }
        }
        if (!found) {
            break;
        }
        if (!rec_remove(s->store, &r)) {
            return plain(rsp, 500u);
        }
        removed++;
    }
    return plain(rsp, (removed == 0u) ? 404u : 204u);
}

/* ---- the admin-body (clause 14.1.6) ---- */

typedef struct pair {
    char name[24];
    size_t name_len;
    char value[URDOS_SCWS_URI_MAX + 1u];
    size_t value_len;
    bool too_long;
} pair;

/* The next name=value pair of the body from *at; false at the end. A pair that does not decode is returned with name_len 0. */
static bool next_pair(const uint8_t *body, size_t len, size_t *at, pair *p)
{
    if (*at >= len) {
        return false;
    }
    size_t start = *at;
    size_t end = start;
    while (end < len && body[end] != '&') {
        end++;
    }
    *at = (end < len) ? end + 1u : end;
    const char *t = (const char *)&body[start];
    size_t tl = end - start;
    const char *eq = memchr(t, '=', tl);
    p->name_len = 0;
    p->value_len = 0;
    p->too_long = false;
    size_t nl = (eq == NULL) ? tl : (size_t)(eq - t);
    if (!urdos_scws_form_decode(t, nl, p->name, sizeof p->name - 1u, &p->name_len)) {
        p->name_len = 0;
        p->too_long = true;
        return true;
    }
    p->name[p->name_len] = '\0';
    if (eq != NULL && !urdos_scws_form_decode(eq + 1, tl - nl - 1u, p->value, sizeof p->value - 1u, &p->value_len)) {
        p->too_long = true;
    }
    p->value[p->value_len] = '\0';
    return true;
}

/* A command's parameters, by its table's rows. */
#define PARAMS_MAX 4u
typedef struct command {
    char name[24];
    size_t name_len;
    pair p[PARAMS_MAX];
    bool has[PARAMS_MAX];
} command;

typedef enum {
    CMD_NONE = 0,
#define URDOS_SCWS_COMMAND_ENUM(name, a, b, c, d, m) CMD_##name,
    URDOS_SCWS_COMMAND_TABLE(URDOS_SCWS_COMMAND_ENUM)
#undef URDOS_SCWS_COMMAND_ENUM
} command_id;
typedef struct command_row {
    const char *name;
    const char *param[PARAMS_MAX];
    uint8_t mandatory;
} command_row;
static const command_row COMMANDS[] = {
#define URDOS_SCWS_COMMAND_ROW(name, a, b, c, d, m) { #name, { a, b, c, d }, m },
    URDOS_SCWS_COMMAND_TABLE(URDOS_SCWS_COMMAND_ROW)
#undef URDOS_SCWS_COMMAND_ROW
};
#define COMMAND_COUNT (sizeof COMMANDS / sizeof COMMANDS[0])

/* The error string of a refusal, clause 14.2.2's form "<error_code> <error_text>: <error context>". */
typedef struct failure {
    urdos_scws_error code;
    char context[2u * URDOS_SCWS_URI_MAX + 8u];
    size_t context_len;
} failure;

static urdos_scws_error fail(failure *f, urdos_scws_error code, const char *a, size_t al, const char *b, size_t bl)
{
    f->code = code;
    f->context_len = 0;
    if (a != NULL && al < sizeof f->context) {
        memcpy(f->context, a, al);
        f->context_len = al;
        if (b != NULL && al + 1u + bl < sizeof f->context) {
            f->context[al] = '=';
            memcpy(&f->context[al + 1u], b, bl);
            f->context_len = al + 1u + bl;
        }
    }
    return code;
}

static urdos_scws_error fail_value(failure *f, urdos_scws_error code, const pair *p)
{
    return fail(f, code, p->name, p->name_len, p->value, p->value_len);
}

static bool value_is(const pair *p, const char *v) { return is_text(p->value, p->value_len, v); }

/* Whether a "true"/"false", "on"/"off" value reads; *v its meaning. */
static bool flag_of(const pair *p, const char *yes, const char *no, bool *v)
{
    if (value_is(p, yes)) {
        *v = true;
        return true;
    }
    if (value_is(p, no)) {
        *v = false;
        return true;
    }
    return false;
}

/* The reserved paths no application is mapped on (clause 14.1.6.9, R8 (m)). */
static bool reserved_path(const char *p, size_t l)
{
    static const char *const R[] = { "/SCWS/admin", "/SCWS/user-admin", "/SCWS/TriggeringRequest", "/config/acp", "/adminUICC" };
    for (size_t i = 0; i < sizeof R / sizeof R[0]; i++) {
        size_t rl = strlen(R[i]);
        if ((l == rl || (l == rl + 2u && p[rl] == '/' && p[rl + 1u] == '*')) && memcmp(p, R[i], rl) == 0) {
            return true;
        }
    }
    return false;
}

static bool remove_where(const urdos_scws *s, uint8_t kind, uint8_t i, const char *v, size_t vl)
{
    rec r;
    for (uint32_t n = 0; n < URDOS_SCWS_STORE_MOST / URDOS_SCWS_RECORD_HEAD; n++) {
        if (!rec_find(s->store, kind, s->slot, i, v, vl, &r)) {
            return true;
        }
        if (!rec_remove(s->store, &r)) {
            return false;
        }
    }
    return false;
}

/* A record added for the owner within its Granted Memory: "0006 no resource" when it does not fit. */
static urdos_scws_error add(const urdos_scws *s, const build *b, uint32_t returned, failure *f)
{
    if (!fits(s, b->owner, build_len(b), returned) || !append(s, b)) {
        return fail(f, URDOS_SCWS_E_RESOURCE, NULL, 0, NULL, 0);
    }
    return URDOS_SCWS_OK;
}

static bool member_of(const urdos_scws *s, const pair *user, const pair *psid, rec *m)
{
    for (bool ok = rec_next(s->store, m, true); ok; ok = rec_next(s->store, m, false)) {
        if (m->kind == URDOS_SCWS_R_MEMBER && m->slot == s->slot && rec_str_is(s->store, m, 0u, user->value, user->value_len) &&
            rec_str_is(s->store, m, 1u, psid->value, psid->value_len)) {
            return true;
        }
    }
    return false;
}

static bool pset_has_realm(const urdos_scws *s, const rec *ps) { (void)s; return ps->count >= 3u && ps->slen[2] != 0u; }

static urdos_scws_error run_command(const urdos_scws *s, const urdos_scws_call *call, command_id id, command *c, failure *f)
{
    uint8_t owner = (call->via == URDOS_SCWS_VIA_ADMIN) ? call->owner : URDOS_SCWS_ISSUER;
    bool full = call->via == URDOS_SCWS_VIA_ADMIN && call->full_protocol;
    pair *p = c->p;
    rec r;
    switch (id) {
    case CMD_set: {
        urdos_scws_config cf;
        if (!urdos_scws_config_get(s, &cf)) {
            return fail(f, URDOS_SCWS_E_UNKNOWN, c->name, c->name_len, NULL, 0);
        }
        if (c->has[0] && !flag_of(&p[0], "on", "off", &cf.http)) {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[0]);
        }
        if (c->has[1] && !flag_of(&p[1], "on", "off", &cf.https)) {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[1]);
        }
        if (c->has[2]) {
            if (!absolute_path(p[2].value, p[2].value_len) || p[2].value_len > URDOS_SCWS_URI_MAX) {
                return fail_value(f, URDOS_SCWS_E_VALUE, &p[2]);
            }
            memcpy(cf.uri, p[2].value, p[2].value_len);
            cf.uri_len = (uint8_t)p[2].value_len;
        }
        if (full && owner != URDOS_SCWS_ISSUER) {
            /* The configuration is the issuer's: another agent may not change it. */
            return fail(f, URDOS_SCWS_E_PARAMETER, c->name, c->name_len, NULL, 0);
        }
        return config_put(s, &cf) ? URDOS_SCWS_OK : fail(f, URDOS_SCWS_E_RESOURCE, NULL, 0, NULL, 0);
    }
    case CMD_dps: {
        uint8_t pa[2];
        if (p[0].value_len == 0u || p[0].value_len > URDOS_SCWS_ID_MAX) {
            return fail_value(f, (p[0].value_len == 0u) ? URDOS_SCWS_E_MISSING : URDOS_SCWS_E_VALUE, &p[0]);
        }
        if (value_is(&p[1], "http")) {
            pa[0] = URDOS_SCWS_P_HTTP;
        } else if (value_is(&p[1], "https")) {
            pa[0] = URDOS_SCWS_P_HTTPS;
        } else if (value_is(&p[1], "admin")) {
            pa[0] = URDOS_SCWS_P_ADMIN;
        } else {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[1]);
        }
        pa[1] = URDOS_SCWS_AUTH_NONE;
        if (c->has[3]) {
            if (value_is(&p[3], "basic")) {
                pa[1] = URDOS_SCWS_AUTH_BASIC;
            } else {
                /* "If a protection set with auth=digest is defined but the SCWS does not implement Digest ...: wrong value: auth=digest". */
                return fail_value(f, URDOS_SCWS_E_VALUE, &p[3]);
            }
        }
        if (c->has[2] && (p[2].value_len == 0u || p[2].value_len > URDOS_SCWS_ID_MAX)) {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[2]);
        }
        if (c->has[2] && !c->has[3]) {
            /* "Auth ... Conditional: must be used if the parameter realm is present". */
            return fail(f, URDOS_SCWS_E_MISSING, "auth", 4u, NULL, 0);
        }
        bool exists = rec_find(s->store, URDOS_SCWS_R_PSET, s->slot, 0u, p[0].value, p[0].value_len, &r);
        if (exists && full && r.owner != owner) {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[0]);
        }
        build b = { URDOS_SCWS_R_PSET, s->slot, exists ? r.owner : owner, 0, 0, { 0 }, { 0 }, NULL, 0 };
        build_str(&b, p[0].value, p[0].value_len);
        build_str(&b, pa, 2u);
        build_str(&b, p[2].value, c->has[2] ? p[2].value_len : 0u);
        urdos_scws_error e = add(s, &b, exists ? r.len : 0u, f);
        if (e != URDOS_SCWS_OK) {
            return e;
        }
        if (exists) {
            /* The old record is found again: the new one went at the end, after it. */
            if (!rec_find(s->store, URDOS_SCWS_R_PSET, s->slot, 0u, p[0].value, p[0].value_len, &r) || !rec_remove(s->store, &r)) {
                return fail(f, URDOS_SCWS_E_UNKNOWN, c->name, c->name_len, NULL, 0);
            }
            /* "If the updated protection set no longer includes a realm parameter all users ... SHALL be automatically removed". */
            if (!c->has[2] && !remove_where(s, URDOS_SCWS_R_MEMBER, 1u, p[0].value, p[0].value_len)) {
                return fail(f, URDOS_SCWS_E_UNKNOWN, c->name, c->name_len, NULL, 0);
            }
        }
        return URDOS_SCWS_OK;
    }
    case CMD_pr: {
        if (!absolute_path(p[0].value, p[0].value_len) || p[0].value_len > URDOS_SCWS_URI_MAX) {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[0]);
        }
        if (full && !may_touch(s, call, p[0].value, p[0].value_len)) {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[0]);
        }
        if (c->has[1] && !rec_find(s->store, URDOS_SCWS_R_PSET, s->slot, 0u, p[1].value, p[1].value_len, &r)) {
            return fail_value(f, URDOS_SCWS_E_NOT_FOUND, &p[1]);
        }
        rec link;
        bool linked = rec_find(s->store, URDOS_SCWS_R_PROTECT, s->slot, 0u, p[0].value, p[0].value_len, &link);
        uint32_t returned = linked ? link.len : 0u;
        if (c->has[1]) {
            build b = { URDOS_SCWS_R_PROTECT, s->slot, owner_of(s, p[0].value, p[0].value_len, owner), 0, 0, { 0 }, { 0 }, NULL, 0 };
            build_str(&b, p[0].value, p[0].value_len);
            build_str(&b, p[1].value, p[1].value_len);
            urdos_scws_error e = add(s, &b, returned, f);
            if (e != URDOS_SCWS_OK) {
                return e;
            }
        }
        if (linked && (!rec_find(s->store, URDOS_SCWS_R_PROTECT, s->slot, 0u, p[0].value, p[0].value_len, &link) || !rec_remove(s->store, &link))) {
            return fail(f, URDOS_SCWS_E_UNKNOWN, c->name, c->name_len, NULL, 0);
        }
        return URDOS_SCWS_OK;
    }
    case CMD_delps: {
        if (!rec_find(s->store, URDOS_SCWS_R_PSET, s->slot, 0u, p[0].value, p[0].value_len, &r)) {
            return fail_value(f, URDOS_SCWS_E_NOT_FOUND, &p[0]);
        }
        if (full && r.owner != owner) {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[0]);
        }
        if (!rec_remove(s->store, &r) || !remove_where(s, URDOS_SCWS_R_PROTECT, 1u, p[0].value, p[0].value_len) ||
            !remove_where(s, URDOS_SCWS_R_MEMBER, 1u, p[0].value, p[0].value_len)) {
            return fail(f, URDOS_SCWS_E_UNKNOWN, c->name, c->name_len, NULL, 0);
        }
        return URDOS_SCWS_OK;
    }
    case CMD_dusr: {
        bool admin = false;
        if (p[0].value_len == 0u || p[0].value_len > URDOS_SCWS_ID_MAX || memchr(p[0].value, ':', p[0].value_len) != NULL) {
            /* RFC 2617 clause 2: user-ID = *<TEXT excluding ":">. */
            return fail_value(f, (p[0].value_len == 0u) ? URDOS_SCWS_E_MISSING : URDOS_SCWS_E_VALUE, &p[0]);
        }
        if (p[1].value_len > URDOS_SCWS_ID_MAX) {
            return fail(f, URDOS_SCWS_E_VALUE, p[1].name, p[1].name_len, NULL, 0);
        }
        if (c->has[2] && !flag_of(&p[2], "true", "false", &admin)) {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[2]);
        }
        bool exists = rec_find(s->store, URDOS_SCWS_R_USER, s->slot, 0u, p[0].value, p[0].value_len, &r);
        if (exists && full && r.owner != owner) {
            /* "This user definition is unique in the whole SCWS": another agent's name. */
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[0]);
        }
        uint8_t a = admin ? 1u : 0u;
        if (exists && !c->has[2]) {
            char old[2];
            if (rec_str(s->store, &r, 2u, old, sizeof old) == 1) {
                a = (uint8_t)old[0];
            }
        }
        build b = { URDOS_SCWS_R_USER, s->slot, exists ? r.owner : owner, 0, 0, { 0 }, { 0 }, NULL, 0 };
        build_str(&b, p[0].value, p[0].value_len);
        build_str(&b, p[1].value, p[1].value_len);
        build_str(&b, &a, 1u);
        urdos_scws_error e = add(s, &b, exists ? r.len : 0u, f);
        if (e == URDOS_SCWS_OK && exists &&
            (!rec_find(s->store, URDOS_SCWS_R_USER, s->slot, 0u, p[0].value, p[0].value_len, &r) || !rec_remove(s->store, &r))) {
            return fail(f, URDOS_SCWS_E_UNKNOWN, c->name, c->name_len, NULL, 0);
        }
        return e;
    }
    case CMD_delusr:
        if (!rec_find(s->store, URDOS_SCWS_R_USER, s->slot, 0u, p[0].value, p[0].value_len, &r)) {
            return fail_value(f, URDOS_SCWS_E_NOT_FOUND, &p[0]);
        }
        if (full && r.owner != owner) {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[0]);
        }
        if (!remove_where(s, URDOS_SCWS_R_MEMBER, 0u, p[0].value, p[0].value_len) ||
            !rec_find(s->store, URDOS_SCWS_R_USER, s->slot, 0u, p[0].value, p[0].value_len, &r) || !rec_remove(s->store, &r)) {
            return fail(f, URDOS_SCWS_E_UNKNOWN, c->name, c->name_len, NULL, 0);
        }
        return URDOS_SCWS_OK;
    case CMD_addusr: {
        rec u, ps;
        if (!rec_find(s->store, URDOS_SCWS_R_USER, s->slot, 0u, p[0].value, p[0].value_len, &u)) {
            return fail_value(f, URDOS_SCWS_E_NOT_FOUND, &p[0]);
        }
        if (!rec_find(s->store, URDOS_SCWS_R_PSET, s->slot, 0u, p[1].value, p[1].value_len, &ps)) {
            return fail_value(f, URDOS_SCWS_E_NOT_FOUND, &p[1]);
        }
        if (!pset_has_realm(s, &ps) || (full && ps.owner != owner)) {
            /* "the SCWS SHALL return an error code "wrong value: psid =xxxx"". */
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[1]);
        }
        if (member_of(s, &p[0], &p[1], &r)) {
            return URDOS_SCWS_OK;
        }
        build b = { URDOS_SCWS_R_MEMBER, s->slot, ps.owner, 0, 0, { 0 }, { 0 }, NULL, 0 };
        build_str(&b, p[0].value, p[0].value_len);
        build_str(&b, p[1].value, p[1].value_len);
        return add(s, &b, 0u, f);
    }
    case CMD_rmvusr:
        if (!member_of(s, &p[0], &p[1], &r)) {
            /* "0004 referenced data not found (e.g. psid or user is not associated to this psid)". */
            rec any;
            const pair *missing = !rec_find(s->store, URDOS_SCWS_R_PSET, s->slot, 0u, p[1].value, p[1].value_len, &any) ? &p[1] : &p[0];
            return fail_value(f, URDOS_SCWS_E_NOT_FOUND, missing);
        }
        if (full && r.owner != owner) {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[1]);
        }
        return rec_remove(s->store, &r) ? URDOS_SCWS_OK : fail(f, URDOS_SCWS_E_UNKNOWN, c->name, c->name_len, NULL, 0);
    case CMD_map: {
        bool intercept = false;
        rec app;
        if (c->has[2] && !flag_of(&p[2], "true", "false", &intercept)) {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[2]);
        }
        if (!rec_find(s->store, URDOS_SCWS_R_APP, s->slot, 0u, p[0].value, p[0].value_len, &app)) {
            return fail_value(f, URDOS_SCWS_E_NOT_FOUND, &p[0]);
        }
        if (full && app.owner != owner) {
            /* "the command SHALL be rejected if ... not allowed to map the requested application". */
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[0]);
        }
        if (!absolute_path(p[1].value, p[1].value_len) || p[1].value_len > URDOS_SCWS_URI_MAX || reserved_path(p[1].value, p[1].value_len) ||
            (full && !may_touch(s, call, p[1].value, p[1].value_len))) {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[1]);
        }
        /* "a "0003 wrong value" error if the path parameter value was already used by an application which is not in interception mode". */
        for (bool ok = rec_next(s->store, &r, true); ok; ok = rec_next(s->store, &r, false)) {
            char flag[2];
            if (r.kind == URDOS_SCWS_R_MAP && r.slot == s->slot && rec_str_is(s->store, &r, 1u, p[1].value, p[1].value_len) &&
                rec_str(s->store, &r, 2u, flag, sizeof flag) == 1 && flag[0] == 0 && !intercept) {
                return fail_value(f, URDOS_SCWS_E_VALUE, &p[1]);
            }
        }
        uint8_t i = intercept ? 1u : 0u;
        build b = { URDOS_SCWS_R_MAP, s->slot, app.owner, 0, 0, { 0 }, { 0 }, NULL, 0 };
        build_str(&b, p[0].value, p[0].value_len);
        build_str(&b, p[1].value, p[1].value_len);
        build_str(&b, &i, 1u);
        return add(s, &b, 0u, f);
    }
    case CMD_unmap: {
        rec app;
        if (!rec_find(s->store, URDOS_SCWS_R_APP, s->slot, 0u, p[0].value, p[0].value_len, &app)) {
            return fail_value(f, URDOS_SCWS_E_NOT_FOUND, &p[0]);
        }
        if (full && app.owner != owner) {
            return fail_value(f, URDOS_SCWS_E_VALUE, &p[0]);
        }
        uint32_t removed = 0;
        for (uint32_t n = 0; n < URDOS_SCWS_STORE_MOST / URDOS_SCWS_RECORD_HEAD; n++) {
            bool found = false;
            for (bool ok = rec_next(s->store, &r, true); ok; ok = rec_next(s->store, &r, false)) {
                if (r.kind == URDOS_SCWS_R_MAP && r.slot == s->slot && rec_str_is(s->store, &r, 0u, p[0].value, p[0].value_len) &&
                    (!c->has[1] || rec_str_is(s->store, &r, 1u, p[1].value, p[1].value_len))) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                break;
            }
            if (!rec_remove(s->store, &r)) {
                return fail(f, URDOS_SCWS_E_UNKNOWN, c->name, c->name_len, NULL, 0);
            }
            removed++;
        }
        if (c->has[1] && removed == 0u) {
            return fail_value(f, URDOS_SCWS_E_NOT_FOUND, &p[1]);
        }
        return URDOS_SCWS_OK;
    }
    default:
        return fail(f, URDOS_SCWS_E_COMMAND, c->name, c->name_len, NULL, 0);
    }
}

/* Clause 14.2.2: the commands of an admin-body in order, the first refusal ends them. */
static urdos_scws_result admin_body(const urdos_scws *s, const urdos_scws_call *call, urdos_scws_response *rsp)
{
    size_t at = 0;
    uint16_t done = 0;
    failure f;
    f.code = URDOS_SCWS_OK;
    pair pr;
    bool have = next_pair(call->body, call->body_len, &at, &pr);
    /* Bounded by the body: each command takes at least one pair. */
    while (have && f.code == URDOS_SCWS_OK) {
        command c;
        memset(&c, 0, sizeof c);
        command_id id = CMD_NONE;
        if (pr.too_long || !is_text(pr.name, pr.name_len, "cmd") || pr.value_len >= sizeof c.name) {
            fail(&f, URDOS_SCWS_E_UNKNOWN, pr.name, pr.name_len, pr.value, pr.value_len);
            break;
        }
        memcpy(c.name, pr.value, pr.value_len);
        c.name_len = pr.value_len;
        for (size_t i = 0; i < COMMAND_COUNT; i++) {
            if (is_text(c.name, c.name_len, COMMANDS[i].name)) {
                id = (command_id)(i + 1u);
            }
        }
        if (id == CMD_NONE && is_text(c.name, c.name_len, "rmusr")) {
            id = CMD_rmvusr;
        }
        /* The command's parameters: every pair up to the next "cmd". */
        for (have = next_pair(call->body, call->body_len, &at, &pr); have && !is_text(pr.name, pr.name_len, "cmd");
             have = next_pair(call->body, call->body_len, &at, &pr)) {
            if (f.code != URDOS_SCWS_OK || id == CMD_NONE) {
                continue;
            }
            size_t k = PARAMS_MAX;
            for (size_t i = 0; i < PARAMS_MAX; i++) {
                if (COMMANDS[id - 1].param[i] != NULL && is_text(pr.name, pr.name_len, COMMANDS[id - 1].param[i])) {
                    k = i;
                }
            }
            if (k == PARAMS_MAX || c.has[k]) {
                fail(&f, URDOS_SCWS_E_PARAMETER, pr.name, pr.name_len, NULL, 0);
            } else if (pr.too_long) {
                fail(&f, URDOS_SCWS_E_VALUE, pr.name, pr.name_len, NULL, 0);
            } else {
                c.p[k] = pr;
                c.has[k] = true;
            }
        }
        if (f.code != URDOS_SCWS_OK) {
            break;
        }
        if (id == CMD_NONE) {
            fail(&f, URDOS_SCWS_E_COMMAND, c.name, c.name_len, NULL, 0);
            break;
        }
        for (size_t i = 0; i < PARAMS_MAX; i++) {
            if ((COMMANDS[id - 1].mandatory >> i) & 1u) {
                if (!c.has[i] || c.p[i].value_len == 0u) {
                    const char *n = COMMANDS[id - 1].param[i];
                    fail(&f, URDOS_SCWS_E_MISSING, n, strlen(n), NULL, 0);
                    break;
                }
            }
        }
        /* The uri and path parameters in the one form the server compares (no agent reaches another's by an escape). */
        for (size_t i = 0; i < PARAMS_MAX && f.code == URDOS_SCWS_OK; i++) {
            const char *n = COMMANDS[id - 1].param[i];
            pair *p = &c.p[i];
            char norm[sizeof p->value];
            size_t nl;
            if (!c.has[i] || n == NULL || !(is_text(n, strlen(n), "uri") || is_text(n, strlen(n), "path")) || p->value_len == 0u) {
                continue;
            }
            if (!urdos_scws_path_normal(p->value, p->value_len, norm, sizeof norm - 1u, &nl)) {
                fail_value(&f, URDOS_SCWS_E_VALUE, p);
            } else {
                memcpy(p->value, norm, nl);
                p->value_len = nl;
                p->value[nl] = '\0';
            }
        }
        if (f.code != URDOS_SCWS_OK || run_command(s, call, id, &c, &f) != URDOS_SCWS_OK) {
            break;
        }
        done++;
    }
    urdos_scws_result res = { 204u, done, f.code };
    if (f.code == URDOS_SCWS_OK) {
        status_line(rsp, 204u);
        puts_(rsp, "Pragma: cmd=");
        putu(rsp, done);
        puts_(rsp, "\r\n\r\n");
        return res;
    }
    /* "the HTTP response status code SHALL be "403" and the Pragma: cmd=CmdNum ...; the body ... text/plain". */
    char text[8u + 32u + sizeof f.context];
    size_t n = 0;
    static const char hex[] = "0123456789ABCDEF";
    unsigned code = (unsigned)f.code;
    /* Error codes are written as the table has them, four hexadecimal digits: "0001" to "0006" and "00FF". */
    char digits[4] = { hex[(code >> 12) & 0xFu], hex[(code >> 8) & 0xFu], hex[(code >> 4) & 0xFu], hex[code & 0xFu] };
    memcpy(text, digits, 4u);
    n = 4u;
    const char *et = urdos_scws_error_text(f.code);
    text[n++] = ' ';
    memcpy(&text[n], et, strlen(et));
    n += strlen(et);
    if (f.context_len != 0u) {
        text[n++] = ':';
        text[n++] = ' ';
        memcpy(&text[n], f.context, f.context_len);
        n += f.context_len;
    }
    res.status = 403u;
    status_line(rsp, 403u);
    puts_(rsp, "Content-Type: text/plain\r\nPragma: cmd=");
    putu(rsp, done);
    puts_(rsp, "\r\nContent-Length: ");
    putu(rsp, (uint32_t)n);
    puts_(rsp, "\r\n\r\n");
    put(rsp, text, n);
    return res;
}

size_t urdos_scws_status_only(uint16_t status, uint8_t *out, size_t cap)
{
    urdos_scws_response rsp = { out, cap, 0u, false, false, 0u, 0u };
    if (urdos_scws_reason(status) == NULL) {
        status = 500u;
    }
    (void)plain(&rsp, status);
    return rsp.overflow ? 0u : rsp.len;
}

static bool type_is(const char *v, size_t vl, const char *t)
{
    size_t tl = strlen(t);
    if (vl < tl) {
        return false;
    }
    for (size_t i = 0; i < tl; i++) {
        char a = v[i];
        if (a >= 'A' && a <= 'Z') {
            a = (char)(a - 'A' + 'a');
        }
        if (a != t[i]) {
            return false;
        }
    }
    return vl == tl || v[tl] == ';' || v[tl] == ' ';
}

bool urdos_scws_resource_body(const urdos_scws *s, const char *path, size_t len, const char *type, uint8_t *out, size_t cap,
                              size_t *out_len, bool *type_ok)
{
    rec r;
    char ct[256];
    int cl;
    if (!resource_find(s, path, len, &r) || r.count < 6u || (cl = rec_str(s->store, &r, 2u, ct, sizeof ct)) < 0) {
        return false;
    }
    uint32_t n = r.at + r.len - r.body;
    *type_ok = type_is(ct, (size_t)cl, type);
    if (n > cap || !s->store->read(s->store->context, r.body, out, n)) {
        return false;
    }
    *out_len = n;
    return true;
}

/* ---- applications (TS 102 588 v17 clause 4) ---- */

const urdos_scws_apps *urdos_scws_applications = NULL;

bool urdos_scws_register(const urdos_scws *s, uint8_t owner, const char *appid, size_t len)
{
    rec r;
    if (len == 0u || len > URDOS_SCWS_ID_MAX || rec_find(s->store, URDOS_SCWS_R_APP, s->slot, 0u, appid, len, &r)) {
        return false;
    }
    build b = { URDOS_SCWS_R_APP, s->slot, owner, 0, 0, { 0 }, { 0 }, NULL, 0 };
    build_str(&b, appid, len);
    return fits(s, owner, build_len(&b), 0u) && append(s, &b);
}

bool urdos_scws_deregister(const urdos_scws *s, const char *appid, size_t len)
{
    rec r;
    if (!rec_find(s->store, URDOS_SCWS_R_APP, s->slot, 0u, appid, len, &r)) {
        return false;
    }
    return rec_remove(s->store, &r) && remove_where(s, URDOS_SCWS_R_MAP, 0u, appid, len);
}

/*
 * Clauses 6.2.1 and 6.3.1: every interception application mapped on the path or a prefix of it is called, then the
 * content providing application of the exact path, else of the longest prefix. *handled false: none serves the request.
 */
static urdos_scws_result applications(const urdos_scws *s, const urdos_scws_call *call, const char *path, size_t len,
                                      urdos_scws_response *rsp, bool *handled)
{
    rec r;
    char appid[URDOS_SCWS_ID_MAX + 1u];
    char best[URDOS_SCWS_ID_MAX + 1u];
    int best_len = -1;
    size_t best_depth = 0;
    const urdos_scws_apps *a = urdos_scws_applications;
    urdos_scws_result res = { 0, 0, URDOS_SCWS_OK };
    *handled = false;
    for (bool ok = rec_next(s->store, &r, true); ok; ok = rec_next(s->store, &r, false)) {
        char pattern[256];
        char flag[2];
        int pl, al;
        size_t depth;
        if (r.kind != URDOS_SCWS_R_MAP || r.slot != s->slot || (al = rec_str(s->store, &r, 0u, appid, sizeof appid)) < 0 ||
            (pl = rec_str(s->store, &r, 1u, pattern, sizeof pattern)) < 0 || rec_str(s->store, &r, 2u, flag, sizeof flag) != 1 ||
            !urdos_scws_pattern_matches(pattern, (size_t)pl, path, len, &depth)) {
            continue;
        }
        if (flag[0] != 0) {
            if (a != NULL && a->selectable(s, appid, (size_t)al)) {
                a->intercept(s, appid, (size_t)al, call->rq);
            }
        } else if (best_len < 0 || depth > best_depth) {
            memcpy(best, appid, (size_t)al);
            best_len = al;
            best_depth = depth;
        }
    }
    if (best_len < 0) {
        return res;
    }
    *handled = true;
    if (a == NULL || !a->selectable(s, best, (size_t)best_len)) {
        return plain(rsp, 503u);
    }
    rsp->len = 0;
    rsp->overflow = false;
    if (!a->provide(s, best, (size_t)best_len, call->rq, call->body, call->body_len, rsp) || rsp->overflow) {
        /* 4.4: in fixed buffer size mode what the application added is discarded and an error status sent. */
        return plain(rsp, 500u);
    }
    res.status = 200u;
    return res;
}

/* ---- the server ---- */

static bool admin_url(const char *p, size_t l) { return urdos_scws_path_equal(p, l, "/SCWS/admin", 11u); }

static bool content_type_is(const urdos_scws_request *rq, const char *t)
{
    size_t vl;
    const char *v = urdos_scws_header_value(rq, URDOS_SCWS_H_CONTENT_TYPE, &vl);
    return v != NULL && type_is(v, vl, t);
}

urdos_scws_result urdos_scws_serve(const urdos_scws *s, const urdos_scws_call *call, urdos_scws_response *rsp)
{
    const urdos_scws_request *rq = call->rq;
    rsp->len = 0;
    rsp->overflow = false;
    rsp->body_len = 0;
    if (!urdos_scws_method_supported(rq->method)) {
        /* Clause 9.2: "an incoming request that is not supported ... Status-Code = 405 (Method not allowed)". */
        return plain(rsp, 405u);
    }
    char norm[URDOS_SCWS_PATH_MAX + 1u];
    const char *path = norm;
    size_t len = 0;
    if (rq->method == URDOS_SCWS_M_OPTIONS && rq->path_len == 1u && rq->path[0] == '*') {
        path = rq->path;
        len = 1u;
    } else if (!urdos_scws_path_normal(rq->path, rq->path_len, norm, sizeof norm, &len)) {
        /* Every comparison below (ownership, protection, mapping, the page) sees this one form. */
        return plain(rsp, 400u);
    }
    if (rq->method == URDOS_SCWS_M_OPTIONS) {
        status_line(rsp, 200u);
        puts_(rsp, "Allow: OPTIONS, GET, HEAD, POST, PUT, DELETE, TRACE\r\nContent-Length: 0\r\n\r\n");
        urdos_scws_result res = { 200u, 0, URDOS_SCWS_OK };
        return res;
    }
    if (rq->method == URDOS_SCWS_M_TRACE) {
        /* RFC 2616 clause 9.8: the request as received, Content-Type "message/http". */
        status_line(rsp, 200u);
        puts_(rsp, "Content-Type: message/http\r\nContent-Length: ");
        putu(rsp, (uint32_t)rq->head_len);
        puts_(rsp, "\r\n\r\n");
        put(rsp, rq->head, rq->head_len);
        urdos_scws_result res = { 200u, 0, URDOS_SCWS_OK };
        return res;
    }
    urdos_scws_config c;
    if (!urdos_scws_config_get(s, &c)) {
        return plain(rsp, 500u);
    }
    if (call->via == URDOS_SCWS_VIA_ADMIN && !admin_url(path, len) && absolute_path(path, len) && may_touch(s, call, path, len)) {
        /* Clause 14.1: "If the URI of the HTTP command is assigned to a dynamic content application then the command is processed by the application itself". */
        bool handled;
        urdos_scws_result app = applications(s, call, path, len, rsp, &handled);
        if (handled) {
            return app;
        }
    }
    if (call->via == URDOS_SCWS_VIA_ADMIN) {
        switch (rq->method) {
        case URDOS_SCWS_M_PUT:
            return put_resource(s, call, path, len, rsp);
        case URDOS_SCWS_M_DELETE:
            return delete_resource(s, call, path, len, rsp);
        case URDOS_SCWS_M_POST:
            if (admin_url(path, len)) {
                if (!content_type_is(rq, "application/x-www-form-urlencoded")) {
                    return plain(rsp, 415u);
                }
                return admin_body(s, call, rsp);
            }
            return plain(rsp, 404u);
        default:
            if (!absolute_path(path, len)) {
                return plain(rsp, 400u);
            }
            if (!may_touch(s, call, path, len)) {
                return plain(rsp, 403u);
            }
            return get_resource(s, call, path, len, rsp);
        }
    }
    /* The terminal: the operational mode (clause 14.1.6.1). */
    if ((call->via == URDOS_SCWS_VIA_HTTP && !c.http) || (call->via == URDOS_SCWS_VIA_HTTPS && !c.https)) {
        return plain(rsp, 503u);
    }
    if (admin_url(path, len) || rq->method == URDOS_SCWS_M_PUT || rq->method == URDOS_SCWS_M_DELETE) {
        /* Clause 14: "/SCWS/admin" is the administration entities' alone; PUT and DELETE are not for a terminal client. */
        return plain(rsp, 403u);
    }
    if (len == 1u && path[0] == '/') {
        /* Clause 9.2: a GET on "/" is converted into a GET on the default page. */
        if (c.uri_len != 0u) {
            path = c.uri;
            len = c.uri_len;
        } else {
            path = "/index.html";
            len = 11u;
        }
    }
    uint16_t refused = security(s, call, path, len, rsp);
    if (refused != 0u) {
        urdos_scws_result res = { refused, 0, URDOS_SCWS_OK };
        return res;
    }
    bool handled;
    urdos_scws_result app = applications(s, call, path, len, rsp, &handled);
    if (handled) {
        return app;
    }
    if (rq->method == URDOS_SCWS_M_POST) {
        /* A POST is for an application (clause 14.1.3); none is mapped on the path. */
        return plain(rsp, 405u);
    }
    return get_resource(s, call, path, len, rsp);
}
