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
 * UrdOS: the DER writer, and the reader of what is in memory whole. One home for every response the card encodes and
 * every request it decodes (ES10, the eUICC Package and its result, the notifications): nothing else writes a tag or a
 * length of ITU-T X.690 (02/2021), a request in memory is read by nothing else (a package that comes as a stream is
 * read by urdos/package.h), and the rules DER has for the content of a BOOLEAN, an INTEGER, a BIT STRING, a NULL, an
 * OBJECT IDENTIFIER and a UTF8String are here once.
 *
 * A value is written from its end to its beginning, into the end of the caller's buffer: the content first, then the
 * header that needs its length. So a constructed value is "mark, the members last to first, head". Nothing is
 * allocated, and one refusal (no room, a tag that cannot be) makes the whole output void.
 */
#ifndef URDOS_DER_OUT_H
#define URDOS_DER_OUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/package.h"

typedef struct urdos_der_out {
    uint8_t *buffer;
    size_t capacity;
    size_t at; /* the first octet written so far; the output is buffer[at .. capacity) */
    bool ok;
    /*
     * A pass that keeps a part (urdos_der_out_count, urdos_der_out_window): the output is written at virtual places in
     * [0, capacity), and only the octets at [base, base + kept) are kept, buffer[0] for base; a count keeps none.
     */
    bool partial;
    size_t base;
    size_t kept;
    uint8_t last; /* the octet written last: the one at `at` */
} urdos_der_out;

void urdos_der_out_begin(urdos_der_out *out, uint8_t *buffer, size_t capacity);
/*
 * The same encoder run again for a value too long for the memory the card has for it, a piece at a time (a response that
 * GET RESPONSE hands out; core/src/isdr.c): a count, which keeps nothing and gives the value's length, and a window,
 * which keeps octets [from, from + len) of the value whose length the count gave. Both write at virtual places, so marks
 * and heads are as in a whole pass; a pass that asks for room to fill later (urdos_der_out_room) is refused in them.
 */
void urdos_der_out_count(urdos_der_out *out);
void urdos_der_out_window(urdos_der_out *out, uint8_t *buffer, size_t len, size_t total, size_t from);
/* The length written so far: of the whole value once the encoder is done. */
size_t urdos_der_out_length(const urdos_der_out *out);
/* The most a counted or windowed value can be. */
#define URDOS_DER_OUT_VIRTUAL 0x00FFFFFFu
/* Where the output begins now: what is written after this call and before the head belongs to the head's value. */
size_t urdos_der_out_mark(const urdos_der_out *out);
/* Octets as they are, before what is there. */
void urdos_der_out_raw(urdos_der_out *out, const uint8_t *data, size_t len);
/* The tag and the length (shortest form, clause 10.1) of everything written since `mark`. */
void urdos_der_out_head(urdos_der_out *out, urdos_der_tag tag, size_t mark);
/* A primitive value whole. */
void urdos_der_out_value(urdos_der_out *out, urdos_der_tag tag, const uint8_t *data, size_t len);
/* A non-negative INTEGER or ENUMERATED in its shortest form (clause 8.3.2) under `tag`. */
void urdos_der_out_unsigned(urdos_der_out *out, urdos_der_tag tag, uint32_t value);
/*
 * A non-negative INTEGER given as `len` octets big-endian (a scalar of an ECDSA-Sig-Value, RFC 5480 Appendix A), in its
 * shortest form under `tag`: the leading zero octets left out, a zero octet put before a top bit that is set.
 */
void urdos_der_out_unsigned_octets(urdos_der_out *out, urdos_der_tag tag, const uint8_t *value, size_t len);
/* A BOOLEAN under `tag`: one octet, TRUE with all eight bits set (clauses 8.2.1 and 11.1). */
void urdos_der_out_boolean(urdos_der_out *out, urdos_der_tag tag, bool value);
/*
 * The value of a bit string: bit 0 is the top bit of the first octet (clause 8.6.2.1), `count` bits are of it. What the
 * last octet holds behind them is not looked at.
 */
typedef struct urdos_der_bits {
    const uint8_t *octets;
    size_t count;
} urdos_der_bits;
/*
 * A BIT STRING with named bits under `tag`: the trailing 0 bits are left out, so that no bit at all is the initial octet
 * alone (clause 11.2.2 with its NOTE 2), and the unused bits of the last octet are 0 (clause 11.2.1). A table of a fixed
 * size can be handed in as it is. Bits from nowhere make the output void.
 */
void urdos_der_out_bits(urdos_der_out *out, urdos_der_tag tag, urdos_der_bits bits);
/* The same from a mask: named bit n is 1 << n. */
void urdos_der_out_bits_mask(urdos_der_out *out, urdos_der_tag tag, uint32_t mask);
/*
 * `len` octets of zero before what is there, and where they are: the place of something that is made after the output
 * around it is written (a signature over a part of the value it stands in). NULL when there is no room for them.
 */
uint8_t *urdos_der_out_room(urdos_der_out *out, size_t len);
/* Makes the output void: for an encoder that was handed what is no value of its type. */
void urdos_der_out_refuse(urdos_der_out *out);
/* The output and its length; NULL when anything was refused. */
const uint8_t *urdos_der_out_data(const urdos_der_out *out, size_t *len);

/*
 * ---- reading a value that is in memory whole ----
 *
 * The reader of urdos/package.h takes a stream in pieces and hands out events; a request that is in memory whole is
 * walked with this instead: one value after the other, each with the same rules (the tag and the length in their
 * shortest forms, a definite length, a value that ends inside what holds it). The members of a constructed value are
 * walked by a second call on its content.
 */
typedef struct urdos_der_item {
    urdos_der_tag tag;
    const uint8_t *value;  /* the content */
    uint32_t length;
    const uint8_t *whole;  /* the value with its tag and length: what a signature is made over */
    uint32_t whole_length;
} urdos_der_item;

typedef enum {
    URDOS_DER_IN_ITEM = 0, /* a value; *at is behind it */
    URDOS_DER_IN_END,      /* nothing is left */
    URDOS_DER_IN_BAD       /* what is there is not DER, or ends before its value does */
} urdos_der_in_status;

urdos_der_in_status urdos_der_in_next(const uint8_t *data, size_t len, size_t *at, urdos_der_item *item);

/*
 * The tag and the length at the beginning of `data`, of a value whose content need not be there (the first command of a
 * value that comes in pieces): how many octets the two take, 0 when they are not DER or not all there. With `length`
 * NULL only the tag is read, and its octets counted, whatever follows it. Nothing is written for 0.
 */
size_t urdos_der_in_head(const uint8_t *data, size_t len, urdos_der_tag *tag, uint32_t *length);

/* Whether what was read is a value of the type it was read as, and when not, whether it is DER at all. */
typedef enum {
    URDOS_DER_FITS = 0,
    URDOS_DER_NOT_DER, /* not DER, or cut */
    URDOS_DER_NOT_TYPE /* DER, and not what the type has there */
} urdos_der_fit;

/*
 * A value under `tag` that is all of `data`. URDOS_DER_NOT_DER: nothing, no DER value, or octets behind the value;
 * URDOS_DER_NOT_TYPE: one value whole, under another tag.
 */
urdos_der_fit urdos_der_in_whole(const uint8_t *data, size_t len, urdos_der_tag tag, urdos_der_item *item);
/*
 * The one value a content is (a CHOICE or an open type under a tag of its own, ITU-T X.680 (02/2021) clause 31.2.7 c).
 * URDOS_DER_NOT_TYPE: no value, or more than one.
 */
urdos_der_fit urdos_der_in_single(const uint8_t *data, size_t len, urdos_der_item *item);

/*
 * ---- the members of a constructed value, in the order of its type ----
 *
 * The walk stands at one member: `item` when `state` is URDOS_DER_IN_ITEM. A member is taken by its tag, in the order
 * the type has its members; one that is not taken stays at hand for the member after an OPTIONAL one. A member the type
 * cannot be without and that is not taken is the caller's to refuse (`state` says whether what stands there is DER).
 */
typedef struct urdos_der_walk {
    const uint8_t *data;
    size_t len;
    size_t at;                 /* behind the member at hand */
    urdos_der_item item;       /* the member at hand */
    urdos_der_in_status state; /* of the member at hand: there, the end, or not DER */
} urdos_der_walk;

void urdos_der_walk_begin(urdos_der_walk *walk, const uint8_t *data, size_t len);
/* The member at hand when it bears exactly this tag: handed out, and the walk is at the next. Else nothing is written. */
bool urdos_der_walk_take(urdos_der_walk *walk, urdos_der_tag tag, urdos_der_item *item);
/* Past the member at hand, whatever it is. */
void urdos_der_walk_pass(urdos_der_walk *walk);
/*
 * The end of the type's members: the extension rule. What still stands there is passed over as members of a later
 * version of the type, at the one place where a type gets them in a module with EXTENSIBILITY IMPLIED, behind its last
 * member (ITU-T X.680 (02/2021) clause 13.4: "the last position in the type"); `*extended` (when asked for) says that
 * something was passed over, for a caller that refuses it. A value that is one of `members` again is not passed over:
 * it is a member twice or out of its order (ITU-T X.690 (02/2021) clause 8.9.2), URDOS_DER_NOT_TYPE. URDOS_DER_NOT_DER
 * when what stands there is not DER; of the two, the one that comes first in the octets.
 */
typedef enum {
    /*
     * A member again is a value with a member's tag, which is its class and its number (ITU-T X.690 (02/2021) clause
     * 8.1.2.1); in the form its type does not have it is that member all the same, and refused.
     */
    URDOS_DER_AGAIN_BY_TAG = 0,
    /*
     * Only a value with a member's class, number and form is that member again; its tag in the other form is passed
     * over like a member nobody names. The looser reading, for the codecs whose tests have it so.
     */
    URDOS_DER_AGAIN_BY_FORM
} urdos_der_again;

urdos_der_fit urdos_der_walk_end(urdos_der_walk *walk, const urdos_der_tag *members, size_t count, urdos_der_again again, bool *extended);

/*
 * ---- the contents of the single types, as DER has them ----
 *
 * Each takes the content of a value (urdos_der_item's `value` and `length`) and says whether it is DER for the type.
 */
/* BOOLEAN: one octet, '00' or 'FF' (ITU-T X.690 (02/2021) clauses 8.2.1 and 11.1). */
bool urdos_der_in_boolean(const uint8_t *value, size_t length, bool *out);
/* NULL: no octet (clause 8.8.2). */
bool urdos_der_in_null(const uint8_t *value, size_t length);

typedef enum {
    URDOS_DER_INTEGER_NOT_DER = 0, /* no octet, or more octets than the value needs (clauses 8.3.1 and 8.3.2) */
    URDOS_DER_INTEGER_VALUE,       /* a value of -2^63 to 2^63 - 1: in `*out` */
    URDOS_DER_INTEGER_BEYOND       /* DER, and a value beyond those; `*out` is 0 */
} urdos_der_integer;

/* INTEGER, signed (clause 8.3.3): "not DER" is told apart from "more than the caller can hold". */
urdos_der_integer urdos_der_in_integer(const uint8_t *value, size_t length, int64_t *out);
/*
 * BIT STRING (clauses 8.6.2.2 and 8.6.2.3: the initial octet counts the unused bits of the last, 0 to 7, and is zero
 * when there is no bit; clause 11.2.1: the unused bits are 0). With `named` the string is one with named bits, which
 * DER has without trailing 0 bits (clause 11.2.2): its last bit is 1. The bits are handed out where they are.
 */
bool urdos_der_in_bits(const uint8_t *value, size_t length, bool named, urdos_der_bits *bits);
/* The first 32 bits as a mask, bit n as 1 << n; `*beyond` (when asked for) says that a bit behind them is 1. Bits from
 * nowhere are none. */
uint32_t urdos_der_bits_mask(urdos_der_bits bits, bool *beyond);
/*
 * OBJECT IDENTIFIER: the shape of its content (clause 8.19.2): subidentifiers in base 128, the last octet of each with
 * bit 8 clear, none beginning with '80', one at least.
 */
bool urdos_der_in_oid(const uint8_t *value, size_t length);

/*
 * ---- UTF-8 ----
 *
 * What a UTF8String holds (ITU-T X.690 (02/2021) clause 8.23.10), by the syntax of RFC 3629 clause 4: no character in
 * more octets than it needs, no surrogate, nothing beyond U+10FFFF.
 */
/* The octets of the one UTF8-char at `s`, 1 to 4; 0 when nothing is there or what is there is none. */
size_t urdos_utf8_character(const uint8_t *s, size_t len);
/* Whether `s` is UTF8-octets whole, and of how many characters: what the SIZE of a UTF8String bounds (ITU-T X.680
 * (02/2021) clause 51.5.4). */
bool urdos_utf8(const uint8_t *s, size_t len, size_t *characters);

#endif
