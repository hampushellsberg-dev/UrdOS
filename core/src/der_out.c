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

/* UrdOS: the DER writer (urdos/der_out.h). */
#include "urdos/der_out.h"

#include <string.h>

void urdos_der_out_begin(urdos_der_out *out, uint8_t *buffer, size_t capacity)
{
    out->buffer = buffer;
    out->capacity = capacity;
    out->at = capacity;
    out->ok = buffer != NULL;
    out->partial = false;
    out->base = 0u;
    out->kept = capacity;
    out->last = 0u;
}

void urdos_der_out_count(urdos_der_out *out)
{
    out->buffer = NULL;
    out->capacity = URDOS_DER_OUT_VIRTUAL;
    out->at = URDOS_DER_OUT_VIRTUAL;
    out->ok = true;
    out->partial = true;
    out->base = 0u;
    out->kept = 0u;
    out->last = 0u;
}

void urdos_der_out_window(urdos_der_out *out, uint8_t *buffer, size_t len, size_t total, size_t from)
{
    urdos_der_out_count(out);
    /* The value ends at the virtual end, so it begins at capacity - total: octet `from` of it is there plus `from`. */
    if (buffer == NULL || total > URDOS_DER_OUT_VIRTUAL || from > total || len > total - from) {
        out->ok = false;
        return;
    }
    out->buffer = buffer;
    out->base = URDOS_DER_OUT_VIRTUAL - total + from;
    out->kept = len;
}

size_t urdos_der_out_length(const urdos_der_out *out)
{
    return out->capacity - out->at;
}

/* The octet at virtual place `at`, kept when the pass keeps that place. */
static void keep(urdos_der_out *out, size_t at, uint8_t octet)
{
    if (!out->partial) {
        out->buffer[at] = octet;
    } else if (at >= out->base && at - out->base < out->kept) {
        out->buffer[at - out->base] = octet;
    }
}

size_t urdos_der_out_mark(const urdos_der_out *out)
{
    return out->at;
}

static void put(urdos_der_out *out, uint8_t octet)
{
    if (!out->ok || out->at == 0u) {
        out->ok = false;
        return;
    }
    out->at--;
    keep(out, out->at, octet);
    out->last = octet;
}

void urdos_der_out_raw(urdos_der_out *out, const uint8_t *data, size_t len)
{
    if (!out->ok || len > out->at || (data == NULL && len > 0u)) {
        out->ok = false;
        return;
    }
    out->at -= len;
    if (len == 0u) {
        return;
    }
    if (out->partial) {
        size_t i;

        for (i = 0u; i < len; i++) {
            keep(out, out->at + i, data[i]);
        }
    } else {
        /* memmove: a caller may hand in octets that already lie where they go (a response made at the end of the same buffer). */
        memmove(&out->buffer[out->at], data, len);
    }
    out->last = data[0];
}

void urdos_der_out_head(urdos_der_out *out, urdos_der_tag tag, size_t mark)
{
    uint32_t number = URDOS_DER_NUMBER(tag);
    size_t length;

    if (!out->ok || mark < out->at || mark > out->capacity || number > 0x1FFFFFu) {
        out->ok = false;
        return;
    }
    length = mark - out->at;
    /* The length: one octet up to 127, else the count of octets and the value, the fewest there are (clause 10.1). */
    if (length < 0x80u) {
        put(out, (uint8_t)length);
    } else {
        uint8_t octets = 0u;

        while (length > 0u) {
            put(out, (uint8_t)(length & 0xFFu));
            length >>= 8;
            octets++;
        }
        put(out, (uint8_t)(0x80u | octets));
    }
    /* The identifier: a number up to 30 in the first octet, else base 128 behind '1F' (clause 8.1.2). */
    if (number < 31u) {
        put(out, (uint8_t)((URDOS_DER_FORM(tag) & 0xE0u) | number));
    } else {
        put(out, (uint8_t)(number & 0x7Fu));
        number >>= 7;
        while (number > 0u) {
            put(out, (uint8_t)(0x80u | (number & 0x7Fu)));
            number >>= 7;
        }
        put(out, (uint8_t)((URDOS_DER_FORM(tag) & 0xE0u) | 0x1Fu));
    }
}

void urdos_der_out_value(urdos_der_out *out, urdos_der_tag tag, const uint8_t *data, size_t len)
{
    size_t mark = urdos_der_out_mark(out);

    urdos_der_out_raw(out, data, len);
    urdos_der_out_head(out, tag, mark);
}

void urdos_der_out_unsigned(urdos_der_out *out, urdos_der_tag tag, uint32_t value)
{
    size_t mark = urdos_der_out_mark(out);

    do {
        put(out, (uint8_t)(value & 0xFFu));
        value >>= 8;
    } while (value > 0u);
    /* A leading octet with its top bit set would read as negative: one zero octet before it (clause 8.3.3). */
    if (out->ok && (out->last & 0x80u) != 0u) {
        put(out, 0x00u);
    }
    urdos_der_out_head(out, tag, mark);
}

void urdos_der_out_unsigned_octets(urdos_der_out *out, urdos_der_tag tag, const uint8_t *value, size_t len)
{
    size_t mark = urdos_der_out_mark(out);

    /* The leading zero octets left out, one octet kept at least (clause 8.3.2). */
    while (len > 1u && value[0] == 0x00u) {
        value++;
        len--;
    }
    if (len == 0u) {
        put(out, 0x00u);
    } else {
        urdos_der_out_raw(out, value, len);
    }
    /* As urdos_der_out_unsigned: a leading octet with its top bit set gets one zero octet before it (clause 8.3.3). */
    if (out->ok && (out->last & 0x80u) != 0u) {
        put(out, 0x00u);
    }
    urdos_der_out_head(out, tag, mark);
}

void urdos_der_out_boolean(urdos_der_out *out, urdos_der_tag tag, bool value)
{
    uint8_t octet = value ? 0xFFu : 0x00u;

    urdos_der_out_value(out, tag, &octet, 1u);
}

void urdos_der_out_bits(urdos_der_out *out, urdos_der_tag tag, urdos_der_bits bits)
{
    size_t mark = urdos_der_out_mark(out);
    size_t count = bits.count;
    size_t octets;
    uint8_t unused;

    if (bits.octets == NULL && count > 0u) {
        urdos_der_out_refuse(out);
        return;
    }
    /* Clause 11.2.2: the trailing 0 bits are no part of what is encoded. */
    while (count > 0u && (bits.octets[(count - 1u) / 8u] & (0x80u >> ((count - 1u) % 8u))) == 0u) {
        count--;
    }
    octets = (count + 7u) / 8u;
    unused = (uint8_t)(octets * 8u - count);
    if (octets > 0u) {
        /* What the caller's last octet holds behind the last bit is not part of the value: the unused bits are 0. */
        uint8_t last = (uint8_t)(bits.octets[octets - 1u] & (0xFFu << unused));

        urdos_der_out_raw(out, &last, 1u);
        urdos_der_out_raw(out, bits.octets, octets - 1u);
    }
    urdos_der_out_raw(out, &unused, 1u);
    urdos_der_out_head(out, tag, mark);
}

void urdos_der_out_bits_mask(urdos_der_out *out, urdos_der_tag tag, uint32_t mask)
{
    uint8_t octets[4] = { 0u, 0u, 0u, 0u };
    urdos_der_bits bits;
    unsigned i;

    for (i = 0u; i < 32u; i++) {
        if ((mask & ((uint32_t)1u << i)) != 0u) {
            octets[i / 8u] |= (uint8_t)(0x80u >> (i % 8u));
        }
    }
    bits.octets = octets;
    bits.count = 32u;
    urdos_der_out_bits(out, tag, bits);
}

uint8_t *urdos_der_out_room(urdos_der_out *out, size_t len)
{
    /* Room filled later is the whole pass's alone: a counted or windowed pass has no place to give. */
    if (!out->ok || len > out->at || out->partial) {
        out->ok = false;
        return NULL;
    }
    out->at -= len;
    memset(&out->buffer[out->at], 0, len);
    out->last = 0u;
    return &out->buffer[out->at];
}

void urdos_der_out_refuse(urdos_der_out *out)
{
    out->ok = false;
}

const uint8_t *urdos_der_out_data(const urdos_der_out *out, size_t *len)
{
    if (!out->ok || out->partial) {
        *len = 0u;
        return NULL;
    }
    *len = out->capacity - out->at;
    return &out->buffer[out->at];
}

/*
 * The identifier at data[*at] and, when `value_length` is asked for, the length behind it: the one place where a tag and
 * a length are read. *at is behind what was read. Nothing of the content is looked at, and whether it is there is the
 * caller's to judge.
 */
static urdos_der_in_status header(const uint8_t *data, size_t len, size_t *at, uint8_t *lead, uint32_t *tag_number, uint32_t *value_length)
{
    size_t p = *at;
    uint32_t number;
    uint32_t length;
    uint8_t first;

    if (p >= len) {
        return URDOS_DER_IN_BAD;
    }
    first = data[p++];
    number = first & 0x1Fu;
    if (number == 0x1Fu) {
        /* The long form: base 128, no leading zero group, and only for a number of 31 and more (X.690 clause 8.1.2.4). */
        unsigned groups = 0u;

        number = 0u;
        for (;;) {
            uint8_t octet;

            if (p >= len || groups == 3u) {
                return URDOS_DER_IN_BAD;
            }
            octet = data[p++];
            if (groups == 0u && octet == 0x80u) {
                return URDOS_DER_IN_BAD;
            }
            number = (number << 7) | (octet & 0x7Fu);
            groups++;
            if ((octet & 0x80u) == 0u) {
                break;
            }
        }
        if (number < 31u) {
            return URDOS_DER_IN_BAD;
        }
    }
    *lead = first;
    *tag_number = number;
    if (value_length == NULL) {
        *at = p;
        return URDOS_DER_IN_ITEM;
    }
    if (p >= len) {
        return URDOS_DER_IN_BAD;
    }
    length = data[p++];
    if (length >= 0x80u) {
        /* Definite, and in the fewest octets (clause 10.1); four of them at most. */
        unsigned octets = length & 0x7Fu;
        unsigned i;

        if (octets == 0u || octets > 4u || octets > len - p || data[p] == 0x00u) {
            return URDOS_DER_IN_BAD;
        }
        length = 0u;
        for (i = 0u; i < octets; i++) {
            length = (length << 8) | data[p++];
        }
        if (length < 0x80u) {
            return URDOS_DER_IN_BAD;
        }
    }
    *value_length = length;
    *at = p;
    return URDOS_DER_IN_ITEM;
}

urdos_der_in_status urdos_der_in_next(const uint8_t *data, size_t len, size_t *at, urdos_der_item *item)
{
    size_t p = *at;
    uint32_t number;
    uint32_t length;
    uint8_t first;

    if (p >= len) {
        return (p == len) ? URDOS_DER_IN_END : URDOS_DER_IN_BAD;
    }
    if (data == NULL) {
        return URDOS_DER_IN_BAD;
    }
    if (header(data, len, &p, &first, &number, &length) != URDOS_DER_IN_ITEM) {
        return URDOS_DER_IN_BAD;
    }
    if (length > len - p) {
        return URDOS_DER_IN_BAD;
    }
    item->tag = URDOS_DER_TAG(first & 0xE0u, number);
    item->value = &data[p];
    item->length = length;
    item->whole = &data[*at];
    item->whole_length = (uint32_t)(p - *at) + length;
    *at = p + length;
    return URDOS_DER_IN_ITEM;
}

size_t urdos_der_in_head(const uint8_t *data, size_t len, urdos_der_tag *tag, uint32_t *length)
{
    size_t p = 0u;
    uint32_t number;
    uint32_t content = 0u;
    uint8_t lead;

    if (data == NULL || header(data, len, &p, &lead, &number, (length != NULL) ? &content : NULL) != URDOS_DER_IN_ITEM) {
        return 0u;
    }
    *tag = URDOS_DER_TAG(lead & 0xE0u, number);
    if (length != NULL) {
        *length = content;
    }
    return p;
}

urdos_der_fit urdos_der_in_whole(const uint8_t *data, size_t len, urdos_der_tag tag, urdos_der_item *item)
{
    size_t at = 0u;

    if (urdos_der_in_next(data, len, &at, item) != URDOS_DER_IN_ITEM || at != len) {
        return URDOS_DER_NOT_DER;
    }
    return (item->tag == tag) ? URDOS_DER_FITS : URDOS_DER_NOT_TYPE;
}

urdos_der_fit urdos_der_in_single(const uint8_t *data, size_t len, urdos_der_item *item)
{
    size_t at = 0u;
    urdos_der_item second;
    urdos_der_in_status status = urdos_der_in_next(data, len, &at, item);

    if (status == URDOS_DER_IN_ITEM) {
        status = urdos_der_in_next(data, len, &at, &second);
        if (status == URDOS_DER_IN_END) {
            return URDOS_DER_FITS;
        }
    }
    return (status == URDOS_DER_IN_BAD) ? URDOS_DER_NOT_DER : URDOS_DER_NOT_TYPE;
}

/* ---- the members of a constructed value ---- */

void urdos_der_walk_pass(urdos_der_walk *walk)
{
    walk->state = urdos_der_in_next(walk->data, walk->len, &walk->at, &walk->item);
}

void urdos_der_walk_begin(urdos_der_walk *walk, const uint8_t *data, size_t len)
{
    walk->data = data;
    walk->len = len;
    walk->at = 0u;
    urdos_der_walk_pass(walk);
}

bool urdos_der_walk_take(urdos_der_walk *walk, urdos_der_tag tag, urdos_der_item *item)
{
    if (walk->state != URDOS_DER_IN_ITEM || walk->item.tag != tag) {
        return false;
    }
    *item = walk->item;
    urdos_der_walk_pass(walk);
    return true;
}

/* The bit of a tag that says constructed: no part of the tag (ITU-T X.690 (02/2021) clause 8.1.2.1 and 8.1.2.5). */
#define FORM_BIT URDOS_DER_TAG(0x20u, 0u)

urdos_der_fit urdos_der_walk_end(urdos_der_walk *walk, const urdos_der_tag *members, size_t count, urdos_der_again again, bool *extended)
{
    urdos_der_tag ignored = (again == URDOS_DER_AGAIN_BY_FORM) ? 0u : FORM_BIT;
    size_t i;

    /* Members from nowhere: no type is known, so nothing fits it. */
    if (members == NULL && count > 0u) {
        return URDOS_DER_NOT_TYPE;
    }
    while (walk->state == URDOS_DER_IN_ITEM) {
        for (i = 0u; i < count; i++) {
            if (((walk->item.tag ^ members[i]) & ~ignored) == 0u) {
                return URDOS_DER_NOT_TYPE;
            }
        }
        if (extended != NULL) {
            *extended = true;
        }
        urdos_der_walk_pass(walk);
    }
    return (walk->state == URDOS_DER_IN_BAD) ? URDOS_DER_NOT_DER : URDOS_DER_FITS;
}

/* ---- the contents of the single types ---- */

bool urdos_der_in_boolean(const uint8_t *value, size_t length, bool *out)
{
    if (value == NULL || length != 1u || (value[0] != 0x00u && value[0] != 0xFFu)) {
        return false;
    }
    *out = value[0] != 0x00u;
    return true;
}

bool urdos_der_in_null(const uint8_t *value, size_t length)
{
    (void)value;
    return length == 0u;
}

urdos_der_integer urdos_der_in_integer(const uint8_t *value, size_t length, int64_t *out)
{
    uint64_t number;
    size_t i;

    *out = 0;
    if (value == NULL || length == 0u) {
        return URDOS_DER_INTEGER_NOT_DER;
    }
    /* Clause 8.3.2: the first nine bits are neither all zero nor all one. */
    if (length > 1u && ((value[0] == 0x00u && (value[1] & 0x80u) == 0u) || (value[0] == 0xFFu && (value[1] & 0x80u) != 0u))) {
        return URDOS_DER_INTEGER_NOT_DER;
    }
    if (length > sizeof(number)) {
        return URDOS_DER_INTEGER_BEYOND;
    }
    /* Two's complement (clause 8.3.3): the sign is the top bit of the first octet, carried through the octets not there. */
    number = ((value[0] & 0x80u) != 0u) ? UINT64_MAX : 0u;
    for (i = 0u; i < length; i++) {
        number = (number << 8) | value[i];
    }
    *out = (int64_t)number;
    return URDOS_DER_INTEGER_VALUE;
}

bool urdos_der_in_bits(const uint8_t *value, size_t length, bool named, urdos_der_bits *bits)
{
    uint8_t unused;
    uint8_t last;

    bits->octets = NULL;
    bits->count = 0u;
    if (value == NULL || length == 0u) {
        return false;
    }
    unused = value[0];
    if (unused > 7u) {
        return false;
    }
    bits->octets = &value[1];
    if (length == 1u) {
        return unused == 0u;
    }
    last = value[length - 1u];
    if ((last & (uint8_t)((1u << unused) - 1u)) != 0u) {
        return false;
    }
    if (named && (last & (uint8_t)(1u << unused)) == 0u) {
        return false;
    }
    bits->count = (length - 1u) * 8u - unused;
    return true;
}

uint32_t urdos_der_bits_mask(urdos_der_bits bits, bool *beyond)
{
    uint32_t mask = 0u;
    size_t i;

    /* Bits from nowhere are none. */
    if (bits.octets == NULL) {
        bits.count = 0u;
    }
    if (beyond != NULL) {
        *beyond = false;
    }
    for (i = 0u; i < bits.count; i++) {
        if ((bits.octets[i / 8u] & (0x80u >> (i % 8u))) == 0u) {
            continue;
        }
        if (i >= 32u) {
            if (beyond != NULL) {
                *beyond = true;
            }
            break;
        }
        mask |= (uint32_t)1u << i;
    }
    return mask;
}

bool urdos_der_in_oid(const uint8_t *value, size_t length)
{
    size_t i;
    bool begins = true;

    if (value == NULL || length == 0u || (value[length - 1u] & 0x80u) != 0u) {
        return false;
    }
    for (i = 0u; i < length; i++) {
        if (begins && value[i] == 0x80u) {
            return false;
        }
        begins = (value[i] & 0x80u) == 0u;
    }
    return true;
}

/* ---- UTF-8 ---- */

size_t urdos_utf8_character(const uint8_t *s, size_t len)
{
    uint8_t lead;
    uint8_t low = 0x80u;
    uint8_t high = 0xBFu;
    size_t n;
    size_t i;

    if (s == NULL || len == 0u) {
        return 0u;
    }
    /* UTF8-1 to UTF8-4: the second octet's range is narrowed behind 'E0', 'ED', 'F0' and 'F4'. */
    lead = s[0];
    if (lead <= 0x7Fu) {
        return 1u;
    } else if (lead >= 0xC2u && lead <= 0xDFu) {
        n = 2u;
    } else if (lead >= 0xE0u && lead <= 0xEFu) {
        n = 3u;
        low = (lead == 0xE0u) ? 0xA0u : 0x80u;
        high = (lead == 0xEDu) ? 0x9Fu : 0xBFu;
    } else if (lead >= 0xF0u && lead <= 0xF4u) {
        n = 4u;
        low = (lead == 0xF0u) ? 0x90u : 0x80u;
        high = (lead == 0xF4u) ? 0x8Fu : 0xBFu;
    } else {
        return 0u;
    }
    if (len < n || s[1] < low || s[1] > high) {
        return 0u;
    }
    for (i = 2u; i < n; i++) {
        if (s[i] < 0x80u || s[i] > 0xBFu) {
            return 0u;
        }
    }
    return n;
}

bool urdos_utf8(const uint8_t *s, size_t len, size_t *characters)
{
    size_t at = 0u;
    size_t count = 0u;

    while (at < len) {
        size_t n = urdos_utf8_character((s != NULL) ? &s[at] : NULL, len - at);

        if (n == 0u) {
            return false;
        }
        at += n;
        count++;
    }
    if (characters != NULL) {
        *characters = count;
    }
    return true;
}
