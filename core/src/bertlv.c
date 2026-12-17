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

/* UrdOS: the data objects of a BER-TLV structure EF. TS 102 221 v18.4 clauses 8.2.2.4 and 11.3. */
#include <string.h>

#include "urdos/bertlv.h"
#include "urdos/card.h"

/* The first octet of an entry being written: its channel, plus this when its tag has more than one octet. */
#define PENDING_LONG 0x20u
#define END_OF_OBJECTS 0xFFu
#define COPY_CHUNK 64u

_Static_assert(URDOS_CHANNELS_MAX <= PENDING_LONG, "a channel number has to fit below the marker of a longer tag");

size_t urdos_bertlv_tag_parse(const uint8_t *data, size_t len, uint32_t *tag)
{
    uint8_t first;

    if (len == 0u) {
        return 0u;
    }
    first = data[0];
    /* b8 b7 '10': the context-specific class. */
    if ((first & 0xC0u) != 0x80u) {
        return 0u;
    }
    if ((first & 0x1Fu) != 0x1Fu) {
        *tag = first;
        return 1u;
    }
    if (len < 2u) {
        return 0u;
    }
    if ((data[1] & 0x80u) == 0u) {
        /* Two octets for the numbers 31 to 127: a smaller one has the form of one octet. */
        if (data[1] < 0x1Fu) {
            return 0u;
        }
        *tag = ((uint32_t)first << 8) | data[1];
        return 2u;
    }
    /* Three octets, the second '81' to 'FF' ('80' would be a leading group of zeros), the last '00' to '7F'. */
    if (data[1] == 0x80u || len < 3u || (data[2] & 0x80u) != 0u) {
        return 0u;
    }
    *tag = ((uint32_t)first << 16) | ((uint32_t)data[1] << 8) | data[2];
    return 3u;
}

size_t urdos_bertlv_tag_octets(uint32_t tag)
{
    return (tag > 0xFFFFu) ? 3u : ((tag > 0xFFu) ? 2u : 1u);
}

size_t urdos_bertlv_tag_put(uint32_t tag, uint8_t *out)
{
    size_t n = urdos_bertlv_tag_octets(tag);
    size_t i;

    for (i = 0u; i < n; i++) {
        out[i] = (uint8_t)((tag >> (8u * (n - 1u - i))) & 0xFFu);
    }
    return n;
}

size_t urdos_bertlv_length_parse(const uint8_t *data, size_t len, uint32_t *value)
{
    uint32_t v = 0u;
    size_t n;
    size_t i;

    if (len == 0u) {
        return 0u;
    }
    if (data[0] < 0x80u) {
        *value = data[0];
        return 1u;
    }
    n = data[0] & 0x7Fu;
    if (n == 0u || n > 3u || len < 1u + n) {
        return 0u;
    }
    for (i = 1u; i <= n; i++) {
        v = (v << 8) | data[i];
    }
    /* DER: no longer form than the value needs. */
    if (v < ((n == 1u) ? 0x80u : (1u << (8u * (n - 1u))))) {
        return 0u;
    }
    *value = v;
    return 1u + n;
}

size_t urdos_bertlv_length_octets(uint32_t value)
{
    if (value < 0x80u) {
        return 1u;
    }
    if (value <= 0xFFu) {
        return 2u;
    }
    return (value <= 0xFFFFu) ? 3u : 4u;
}

size_t urdos_bertlv_length_put(uint32_t value, uint8_t *out)
{
    size_t n = urdos_bertlv_length_octets(value);
    size_t i;

    if (n == 1u) {
        out[0] = (uint8_t)value;
        return 1u;
    }
    out[0] = (uint8_t)(0x80u | (n - 1u));
    for (i = 1u; i < n; i++) {
        out[i] = (uint8_t)((value >> (8u * (n - 1u - i))) & 0xFFu);
    }
    return n;
}

/* The octets of the body: those of the file that holds the content. */
static bool body_of(const urdos_fs *fs, urdos_node ef, uint32_t *body)
{
    urdos_file_info info;

    if (!urdos_fs_info(fs, ef, &info) || info.kind != URDOS_FILE_EF_BER_TLV) {
        return false;
    }
    *body = info.size;
    return true;
}

/* The entry at `at`; *last when the objects end there. */
static urdos_bertlv_status entry_at(const urdos_fs *fs, urdos_node ef, uint32_t body, uint32_t at, urdos_bertlv_entry *entry, bool *last)
{
    uint8_t head[URDOS_BERTLV_HEAD_MAX];
    uint8_t probe[URDOS_BERTLV_HEAD_MAX];
    uint32_t room = body - at;
    size_t take = (room < sizeof(head)) ? (size_t)room : sizeof(head);
    size_t t;
    size_t l;
    uint32_t tag;
    uint32_t value;
    uint8_t owner = URDOS_BERTLV_VISIBLE;

    *last = false;
    if (at >= body) {
        *last = true;
        return URDOS_BERTLV_OK;
    }
    if (!urdos_fs_read(fs, ef, at, head, take)) {
        return URDOS_BERTLV_BROKEN;
    }
    if (head[0] == END_OF_OBJECTS) {
        *last = true;
        return URDOS_BERTLV_OK;
    }
    memcpy(probe, head, take);
    if (head[0] < URDOS_CHANNELS_MAX) {
        /* Being written, with a tag of one octet: any such tag reads the rest the same way. */
        owner = head[0];
        probe[0] = 0x80u;
    } else if (head[0] >= PENDING_LONG && head[0] < PENDING_LONG + URDOS_CHANNELS_MAX) {
        owner = (uint8_t)(head[0] - PENDING_LONG);
        probe[0] = 0x9Fu;
    }
    t = urdos_bertlv_tag_parse(probe, take, &tag);
    if (t == 0u) {
        return URDOS_BERTLV_BROKEN;
    }
    l = urdos_bertlv_length_parse(&probe[t], take - t, &value);
    if (l == 0u || value > room - (uint32_t)(t + l)) {
        return URDOS_BERTLV_BROKEN;
    }
    entry->at = at;
    entry->tag = (owner == URDOS_BERTLV_VISIBLE) ? tag : 0u;
    entry->head = (uint8_t)(t + l);
    entry->owner = owner;
    entry->value = value;
    return URDOS_BERTLV_OK;
}

static uint32_t entry_size(const urdos_bertlv_entry *entry)
{
    return entry->head + entry->value;
}

typedef bool each_fn(void *context, const urdos_bertlv_entry *entry);

/* Every entry in order, until `each` says enough; *end is where the objects end. */
static urdos_bertlv_status walk(const urdos_fs *fs, urdos_node ef, each_fn *each, void *context, uint32_t *end)
{
    urdos_bertlv_entry entry;
    uint32_t body;
    uint32_t at = 0u;
    bool last;

    if (!body_of(fs, ef, &body)) {
        return URDOS_BERTLV_BROKEN;
    }
    for (;;) {
        urdos_bertlv_status st = entry_at(fs, ef, body, at, &entry, &last);

        if (st != URDOS_BERTLV_OK) {
            return st;
        }
        if (last) {
            break;
        }
        if (each != NULL && !each(context, &entry)) {
            break;
        }
        at += entry_size(&entry);
    }
    if (end != NULL) {
        *end = at;
    }
    return URDOS_BERTLV_OK;
}

static bool live_owner(uint32_t live, uint8_t owner)
{
    return owner < URDOS_CHANNELS_MAX && (live & (1u << owner)) != 0u;
}

typedef struct {
    uint32_t live;
    uint32_t used;
} usage_t;

static bool count_used(void *context, const urdos_bertlv_entry *entry)
{
    usage_t *u = context;

    if (entry->owner == URDOS_BERTLV_VISIBLE || live_owner(u->live, entry->owner)) {
        u->used += entry_size(entry);
    }
    return true;
}

urdos_bertlv_status urdos_bertlv_usage(const urdos_fs *fs, urdos_node ef, uint32_t live, uint32_t *used, uint32_t *end)
{
    usage_t u = { live, 0u };
    uint32_t stop;
    urdos_bertlv_status st = walk(fs, ef, count_used, &u, &stop);

    if (st == URDOS_BERTLV_OK) {
        *used = u.used;
        if (end != NULL) {
            *end = stop;
        }
    }
    return st;
}

typedef struct {
    uint32_t tag;
    uint8_t owner;
    bool found;
    urdos_bertlv_entry entry;
} find_t;

static bool match(void *context, const urdos_bertlv_entry *entry)
{
    find_t *f = context;

    if ((f->owner == URDOS_BERTLV_VISIBLE) ? (entry->owner == URDOS_BERTLV_VISIBLE && entry->tag == f->tag) : (entry->owner == f->owner)) {
        f->entry = *entry;
        f->found = true;
        return false;
    }
    return true;
}

urdos_bertlv_status urdos_bertlv_find(const urdos_fs *fs, urdos_node ef, uint32_t tag, urdos_bertlv_entry *entry)
{
    find_t f = { tag, URDOS_BERTLV_VISIBLE, false, { 0u, 0u, 0u, 0u, 0u } };
    urdos_bertlv_status st = walk(fs, ef, match, &f, NULL);

    if (st != URDOS_BERTLV_OK) {
        return st;
    }
    if (!f.found) {
        return URDOS_BERTLV_NONE;
    }
    *entry = f.entry;
    return URDOS_BERTLV_OK;
}

urdos_bertlv_status urdos_bertlv_find_pending(const urdos_fs *fs, urdos_node ef, uint8_t owner, urdos_bertlv_entry *entry)
{
    find_t f = { 0u, owner, false, { 0u, 0u, 0u, 0u, 0u } };
    urdos_bertlv_status st;

    if (owner >= URDOS_CHANNELS_MAX) {
        return URDOS_BERTLV_NONE;
    }
    st = walk(fs, ef, match, &f, NULL);
    if (st != URDOS_BERTLV_OK) {
        return st;
    }
    if (!f.found) {
        return URDOS_BERTLV_NONE;
    }
    *entry = f.entry;
    return URDOS_BERTLV_OK;
}

typedef struct {
    uint32_t skip;
    uint8_t *out;
    size_t cap;
    size_t got;
    size_t at; /* octets of the tags before this one */
} tags_t;

static bool list_tag(void *context, const urdos_bertlv_entry *entry)
{
    tags_t *t = context;
    uint8_t octets[URDOS_BERTLV_TAG_MAX];
    size_t n;
    size_t i;

    if (entry->owner != URDOS_BERTLV_VISIBLE) {
        return true;
    }
    n = urdos_bertlv_tag_put(entry->tag, octets);
    for (i = 0u; i < n; i++) {
        if (t->at + i >= t->skip && t->got < t->cap) {
            t->out[t->got++] = octets[i];
        }
    }
    t->at += n;
    return true;
}

urdos_bertlv_status urdos_bertlv_tags(const urdos_fs *fs, urdos_node ef, uint32_t skip, uint8_t *out, size_t cap, size_t *got, size_t *total)
{
    tags_t t = { skip, out, cap, 0u, 0u };
    urdos_bertlv_status st = walk(fs, ef, list_tag, &t, NULL);

    if (st != URDOS_BERTLV_OK) {
        return st;
    }
    *got = t.got;
    *total = t.at;
    return URDOS_BERTLV_OK;
}

/* The octets from `from` to `end` go to `to`, which is lower: copied from the front, so none is read after it was written over. */
static bool move_down(urdos_fs *fs, urdos_node ef, uint32_t to, uint32_t from, uint32_t end)
{
    uint8_t chunk[COPY_CHUNK];

    while (from < end) {
        uint32_t n = end - from;

        if (n > COPY_CHUNK) {
            n = COPY_CHUNK;
        }
        if (!urdos_fs_read(fs, ef, from, chunk, n) || !urdos_fs_write(fs, ef, to, chunk, n)) {
            return false;
        }
        from += n;
        to += n;
    }
    return true;
}

/* The entry goes; what follows it moves down, and the objects end where they ended less its octets. */
static urdos_bertlv_status take_out(urdos_fs *fs, urdos_node ef, uint32_t body, const urdos_bertlv_entry *entry, uint32_t end)
{
    static const uint8_t stop = END_OF_OBJECTS;
    uint32_t size = entry_size(entry);

    if (!move_down(fs, ef, entry->at, entry->at + size, end)) {
        return URDOS_BERTLV_BROKEN;
    }
    if (end - size < body && !urdos_fs_write(fs, ef, end - size, &stop, 1u)) {
        return URDOS_BERTLV_BROKEN;
    }
    return URDOS_BERTLV_OK;
}

bool urdos_bertlv_clear(urdos_fs *fs, urdos_node ef)
{
    static const uint8_t empty[COPY_CHUNK] = {
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    };
    urdos_file_info info;
    uint32_t at;

    if (!urdos_fs_info(fs, ef, &info) || info.kind != URDOS_FILE_EF_BER_TLV) {
        return false;
    }
    for (at = 0u; at < info.size; at += COPY_CHUNK) {
        uint32_t n = (info.size - at > COPY_CHUNK) ? COPY_CHUNK : info.size - at;

        if (!urdos_fs_write(fs, ef, at, empty, n)) {
            return false;
        }
    }
    return true;
}

urdos_bertlv_status urdos_bertlv_sweep(urdos_fs *fs, urdos_node ef, uint32_t live, uint32_t tag)
{
    urdos_bertlv_entry entry;
    uint32_t body;
    uint32_t end;
    uint32_t at = 0u;
    bool last;
    urdos_bertlv_status st;

    if (!body_of(fs, ef, &body)) {
        return URDOS_BERTLV_BROKEN;
    }
    st = walk(fs, ef, NULL, NULL, &end);
    if (st != URDOS_BERTLV_OK) {
        return st;
    }
    for (;;) {
        bool goes;

        st = entry_at(fs, ef, body, at, &entry, &last);
        if (st != URDOS_BERTLV_OK) {
            return st;
        }
        if (last) {
            return URDOS_BERTLV_OK;
        }
        goes = (entry.owner == URDOS_BERTLV_VISIBLE) ? (tag != 0u && entry.tag == tag) : !live_owner(live, entry.owner);
        if (!goes) {
            at += entry_size(&entry);
            continue;
        }
        /* What followed it is now at `at`. */
        st = take_out(fs, ef, body, &entry, end);
        if (st != URDOS_BERTLV_OK) {
            return st;
        }
        end -= entry_size(&entry);
    }
}

urdos_bertlv_status urdos_bertlv_append(urdos_fs *fs, urdos_node ef, uint8_t owner, uint32_t tag, uint32_t value, const uint8_t *part,
                                        uint32_t part_len)
{
    static const uint8_t stop = END_OF_OBJECTS;
    uint8_t head[URDOS_BERTLV_HEAD_MAX];
    uint32_t body;
    uint32_t end;
    uint32_t size;
    size_t t;
    size_t n;
    urdos_bertlv_status st;

    if (owner >= URDOS_CHANNELS_MAX || part_len > value || value > URDOS_BERTLV_VALUE_MAX || !body_of(fs, ef, &body)) {
        return URDOS_BERTLV_BROKEN;
    }
    st = walk(fs, ef, NULL, NULL, &end);
    if (st != URDOS_BERTLV_OK) {
        return st;
    }
    t = urdos_bertlv_tag_put(tag, head);
    n = t + urdos_bertlv_length_put(value, &head[t]);
    if (n > body - end || value > body - end - (uint32_t)n) {
        return URDOS_BERTLV_FULL;
    }
    size = (uint32_t)n + value;
    /* Not seen by any reader until the last octet of the value is there. */
    head[0] = (uint8_t)((t == 1u) ? owner : (PENDING_LONG + owner));
    if (!urdos_fs_write(fs, ef, end, head, n) || (part_len != 0u && !urdos_fs_write(fs, ef, end + (uint32_t)n, part, part_len)) ||
        (end + size < body && !urdos_fs_write(fs, ef, end + size, &stop, 1u))) {
        return URDOS_BERTLV_BROKEN;
    }
    if (part_len == value) {
        urdos_bertlv_entry entry = { end, 0u, (uint8_t)n, owner, value };

        return urdos_bertlv_reveal(fs, ef, &entry, tag);
    }
    return URDOS_BERTLV_OK;
}

urdos_bertlv_status urdos_bertlv_write_value(urdos_fs *fs, urdos_node ef, const urdos_bertlv_entry *entry, uint32_t offset, const uint8_t *data,
                                             uint32_t len)
{
    if (offset > entry->value || len > entry->value - offset) {
        return URDOS_BERTLV_BROKEN;
    }
    if (len != 0u && !urdos_fs_write(fs, ef, entry->at + entry->head + offset, data, len)) {
        return URDOS_BERTLV_BROKEN;
    }
    return URDOS_BERTLV_OK;
}

urdos_bertlv_status urdos_bertlv_reveal(urdos_fs *fs, urdos_node ef, const urdos_bertlv_entry *entry, uint32_t tag)
{
    uint8_t first[URDOS_BERTLV_TAG_MAX];
    size_t t = urdos_bertlv_tag_put(tag, first);

    /* The tag the entry was made for: its octets and the length's are the entry's head. */
    if (entry->owner >= URDOS_CHANNELS_MAX || entry->head != t + urdos_bertlv_length_octets(entry->value)) {
        return URDOS_BERTLV_BROKEN;
    }
    if (!urdos_fs_write(fs, ef, entry->at, first, 1u)) {
        return URDOS_BERTLV_BROKEN;
    }
    return URDOS_BERTLV_OK;
}

urdos_bertlv_status urdos_bertlv_read(const urdos_fs *fs, urdos_node ef, const urdos_bertlv_entry *entry, uint32_t offset, uint8_t *out,
                                      uint32_t len)
{
    uint32_t size = entry_size(entry);

    if (entry->owner != URDOS_BERTLV_VISIBLE || offset > size || len > size - offset) {
        return URDOS_BERTLV_BROKEN;
    }
    if (len != 0u && !urdos_fs_read(fs, ef, entry->at + offset, out, len)) {
        return URDOS_BERTLV_BROKEN;
    }
    return URDOS_BERTLV_OK;
}

typedef struct {
    const urdos_fs *fs;
    urdos_node ef;
    uint32_t count;
    bool bad;
} content_t;

typedef struct {
    uint32_t tag;
    uint32_t before;
    uint32_t seen;
    bool twice;
} twice_t;

static bool same_tag(void *context, const urdos_bertlv_entry *entry)
{
    twice_t *w = context;

    if (w->seen == w->before) {
        return false;
    }
    w->seen++;
    if (entry->tag == w->tag) {
        w->twice = true;
        return false;
    }
    return true;
}

static bool check_one(void *context, const urdos_bertlv_entry *entry)
{
    content_t *c = context;
    twice_t w = { entry->tag, c->count, 0u, false };

    /* Only objects: an installation makes no transfer. */
    if (entry->owner != URDOS_BERTLV_VISIBLE) {
        c->bad = true;
        return false;
    }
    /* Clause 8.2.2.4: "A tag can only appear once in an EF." */
    if (walk(c->fs, c->ef, same_tag, &w, NULL) != URDOS_BERTLV_OK || w.twice) {
        c->bad = true;
        return false;
    }
    c->count++;
    return true;
}

urdos_bertlv_status urdos_bertlv_body_check(const urdos_fs *fs, urdos_node ef)
{
    content_t c = { fs, ef, 0u, false };
    uint8_t chunk[COPY_CHUNK];
    uint32_t body;
    uint32_t end;
    urdos_bertlv_status st;

    if (!body_of(fs, ef, &body)) {
        return URDOS_BERTLV_BROKEN;
    }
    st = walk(fs, ef, check_one, &c, &end);
    if (st != URDOS_BERTLV_OK || c.bad) {
        return URDOS_BERTLV_BROKEN;
    }
    /* "If some additional bytes are present between the TLVs, the expected behaviour is not defined": refused. */
    while (end < body) {
        uint32_t n = (body - end < COPY_CHUNK) ? body - end : COPY_CHUNK;
        uint32_t i;

        if (!urdos_fs_read(fs, ef, end, chunk, n)) {
            return URDOS_BERTLV_BROKEN;
        }
        for (i = 0u; i < n; i++) {
            if (chunk[i] != END_OF_OBJECTS) {
                return URDOS_BERTLV_BROKEN;
            }
        }
        end += n;
    }
    return URDOS_BERTLV_OK;
}

urdos_bertlv_status urdos_bertlv_files_check(const urdos_fs *fs)
{
    urdos_node node;

    for (node = 0u; node < fs->node_count; node++) {
        urdos_file_info info;

        if (!urdos_fs_info(fs, node, &info)) {
            /* A slot a deletion freed holds no file. */
            if (urdos_fs_slot_free(fs, node)) {
                continue;
            }
            return URDOS_BERTLV_BROKEN;
        }
        if (info.kind == URDOS_FILE_EF_BER_TLV && (info.flags & URDOS_FILE_LINK) == 0u && urdos_bertlv_body_check(fs, node) != URDOS_BERTLV_OK) {
            return URDOS_BERTLV_BROKEN;
        }
    }
    return URDOS_BERTLV_OK;
}
