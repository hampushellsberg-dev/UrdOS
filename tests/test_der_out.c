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
 * The DER writer against octets worked by hand from ITU-T X.690 (02/2021) clauses 8.1.2, 8.3 and 10.1, and against the tree's own
 * reader; and the readers and writers the codecs share, each rule from its clause (8.2, 8.3, 8.6.2, 8.8, 8.19.2, 10.1, 11.1,
 * 11.2) and from RFC 3629 clause 4.
 */
#include "check.h"
#include "support.h"
#include "urdos/der_out.h"

#include <string.h>

static uint8_t nibble(char c)
{
    return (uint8_t)((c <= '9') ? c - '0' : c - 'A' + 10);
}

static bool is(const urdos_der_out *w, const char *hex)
{
    uint8_t want[64];
    size_t n = 0u;
    size_t len = 0u;
    const uint8_t *data = urdos_der_out_data(w, &len);

    for (; hex[2u * n] != '\0' && n < sizeof(want); n++) {
        want[n] = (uint8_t)((nibble(hex[2u * n]) << 4) | nibble(hex[2u * n + 1u]));
    }
    return data != NULL && len == n && memcmp(data, want, n) == 0;
}

static unsigned seen;

static urdos_der_verdict count(void *context, const urdos_der_event *event)
{
    (void)context;
    seen += (event->kind == URDOS_DER_VALUE || event->kind == URDOS_DER_ENTER) ? 1u : 0u;
    return URDOS_DER_GO;
}

/* One value of `hex` read: its status, and for a value its tag, content length and where the next begins. */
static urdos_der_in_status in_one(const char *hex, urdos_der_item *item, size_t *next)
{
    static uint8_t raw[400];
    size_t n = 0u;

    for (; hex[2u * n] != '\0' && n < sizeof(raw); n++) {
        raw[n] = (uint8_t)((nibble(hex[2u * n]) << 4) | nibble(hex[2u * n + 1u]));
    }
    *next = 0u;
    return urdos_der_in_next(raw, n, next, item);
}

static void test_der_in(void)
{
    /* What is not DER, or is cut: each is refused whole. */
    static const char *const bad[] = {
        "80",         /* a tag and nothing */
        "8001",       /* a length of one and no content */
        "800201",     /* a content cut */
        "1F",         /* a long tag and nothing */
        "9F",         /* the same, context class */
        "9F807F00",   /* a long tag with a leading zero group, and nothing else wrong with it */
        "9F1E00",     /* 30 in the long form */
        "9F81",       /* a long tag cut in its number */
        "9F8181810000", /* a tag number of four groups, and nothing else wrong with it */
        "8080",       /* the indefinite form */
        "30800000",   /* the same on a constructed value */
        "810100",     /* fine: kept out of this list by the loop below */
        "80810100",   /* a length of 1 in the long form */
        "80817F",     /* 127 in the long form */
        "8082008000", /* a leading zero octet in the length */
        "808500000000", /* five length octets */
        "8081",       /* the length's octets cut */
        "808201",     /* the same */
        "8084FFFFFFFF", /* a length no buffer holds */
    };
    urdos_der_item item;
    size_t next;
    unsigned i;
    uint8_t big[300];

    for (i = 0u; i < sizeof(bad) / sizeof(bad[0]); i++) {
        if (i == 11u) {
            CHECK_EQ_U(in_one(bad[i], &item, &next), URDOS_DER_IN_ITEM);
            continue;
        }
        CHECK_EQ_U(in_one(bad[i], &item, &next), URDOS_DER_IN_BAD);
        CHECK_EQ_U(next, 0u);
    }
    /* A length with a leading zero octet, with its whole content there: only the zero is wrong. */
    memset(big, 0x22, sizeof(big));
    big[0] = 0x80u;
    big[1] = 0x82u;
    big[2] = 0x00u;
    big[3] = 0x80u;
    next = 0u;
    CHECK_EQ_U(urdos_der_in_next(big, 4u + 128u, &next, &item), URDOS_DER_IN_BAD);
    big[1] = 0x81u;
    big[2] = 0x80u;
    next = 0u;
    CHECK_EQ_U(urdos_der_in_next(big, 3u + 128u, &next, &item), URDOS_DER_IN_ITEM);
    CHECK(item.length == 128u && next == 131u);
    /* Nothing is the end; a place behind the end is not. */
    CHECK_EQ_U(in_one("", &item, &next), URDOS_DER_IN_END);
    next = 0u;
    CHECK_EQ_U(urdos_der_in_next(NULL, 0u, &next, &item), URDOS_DER_IN_END);
    CHECK_EQ_U(urdos_der_in_next(NULL, 2u, &next, &item), URDOS_DER_IN_BAD);
    next = 3u;
    CHECK_EQ_U(urdos_der_in_next(big, 2u, &next, &item), URDOS_DER_IN_BAD);

    /* Values: the tag in the reader's form, the content, the whole, the place behind. */
    CHECK_EQ_U(in_one("8000", &item, &next), URDOS_DER_IN_ITEM);
    CHECK(item.tag == URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u) && item.length == 0u && item.whole_length == 2u && next == 2u);
    CHECK_EQ_U(in_one("BF2203810102FF", &item, &next), URDOS_DER_IN_ITEM);
    CHECK(item.tag == URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 34u) && item.length == 3u && item.whole_length == 6u && next == 6u);
    CHECK(item.value == item.whole + 3 && item.value[0] == 0x81u);
    CHECK_EQ_U(in_one("9F1F0107", &item, &next), URDOS_DER_IN_ITEM);
    CHECK(item.tag == URDOS_DER_TAG(URDOS_DER_CONTEXT, 31u) && item.length == 1u);
    CHECK_EQ_U(in_one("7F81800000", &item, &next), URDOS_DER_IN_ITEM);
    CHECK(item.tag == URDOS_DER_TAG(URDOS_DER_APPLICATION_CONSTRUCTED, 0x4000u));
    CHECK_EQ_U(in_one("5FFFFF7F00", &item, &next), URDOS_DER_IN_ITEM);
    CHECK(item.tag == URDOS_DER_TAG(0x40u, 0x1FFFFFu));
    /* A length of 128 and of 256, and what the writer wrote, read back; the members by a second walk. */
    {
        urdos_der_out w;
        size_t len = 0u;
        const uint8_t *data;
        size_t mark;
        size_t at = 0u;
        size_t inner = 0u;
        unsigned sizes[3] = { 127u, 128u, 256u };
        unsigned k;

        memset(big, 0x11, sizeof(big));
        for (k = 0u; k < 3u; k++) {
            static uint8_t buffer[300];

            urdos_der_out_begin(&w, buffer, sizeof(buffer));
            urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 4u), big, sizes[k]);
            data = urdos_der_out_data(&w, &len);
            at = 0u;
            CHECK(data != NULL && urdos_der_in_next(data, len, &at, &item) == URDOS_DER_IN_ITEM && item.length == sizes[k] && at == len);
            CHECK(urdos_der_in_next(data, len, &at, &item) == URDOS_DER_IN_END);
            /* Every cut of it is refused. */
            for (inner = 0u; inner < len; inner += 37u) {
                at = 0u;
                CHECK(urdos_der_in_next(data, inner, &at, &item) == ((inner == 0u) ? URDOS_DER_IN_END : URDOS_DER_IN_BAD));
            }
        }
        {
            uint8_t buffer[32];

            urdos_der_out_begin(&w, buffer, sizeof(buffer));
            mark = urdos_der_out_mark(&w);
            urdos_der_out_unsigned(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 1u), 300u);
            urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), (const uint8_t *)"\x09", 1u);
            urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 60u), mark);
            data = urdos_der_out_data(&w, &len);
            at = 0u;
            CHECK(data != NULL && urdos_der_in_next(data, len, &at, &item) == URDOS_DER_IN_ITEM && at == len);
            CHECK(item.tag == URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 60u));
            {
                urdos_der_item member;
                uint32_t value = 0u;

                inner = 0u;
                CHECK(urdos_der_in_next(item.value, item.length, &inner, &member) == URDOS_DER_IN_ITEM);
                CHECK(member.tag == URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u) && member.length == 1u && member.value[0] == 0x09u);
                CHECK(urdos_der_in_next(item.value, item.length, &inner, &member) == URDOS_DER_IN_ITEM);
                CHECK(member.tag == URDOS_DER_TAG(URDOS_DER_CONTEXT, 1u) && urdos_der_unsigned(member.value, member.length, 1000u, &value) &&
                      value == 300u);
                CHECK(urdos_der_in_next(item.value, item.length, &inner, &member) == URDOS_DER_IN_END);
            }
        }
    }
}

/* ---- the readers and writers the codecs share ---- */

/* The octets of `hex` at the very end of an array, so that a read behind them is one the sanitizer build sees. */
static const uint8_t *at_edge(const char *hex, size_t *n)
{
    static uint8_t edge[96];
    size_t count = strlen(hex) / 2u;
    size_t i;

    for (i = 0u; i < count; i++) {
        edge[sizeof(edge) - count + i] = (uint8_t)((nibble(hex[2u * i]) << 4) | nibble(hex[2u * i + 1u]));
    }
    *n = count;
    return &edge[sizeof(edge) - count];
}

#define CONTEXT(number) URDOS_DER_TAG(URDOS_DER_CONTEXT, (number))
#define CONTEXT_CONSTRUCTED(number) URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, (number))

/* The tag and the length of a value whose content need not be there (ITU-T X.690 (02/2021) clauses 8.1.2 and 10.1). */
static void test_in_head(void)
{
    static const struct {
        const char *hex;
        size_t tag_octets; /* 0: the tag is refused */
        size_t head_octets; /* 0: the tag and the length together are refused */
        urdos_der_tag tag;
        uint32_t length;
    } cases[] = {
        /* Nothing; one octet, which is a tag and no length; a tag whose length is cut. */
        { "", 0u, 0u, 0u, 0u },
        { "80", 1u, 0u, CONTEXT(0u), 0u },
        { "BF36", 2u, 0u, CONTEXT_CONSTRUCTED(54u), 0u },
        { "BF3682", 2u, 0u, CONTEXT_CONSTRUCTED(54u), 0u },
        { "BF368201", 2u, 0u, CONTEXT_CONSTRUCTED(54u), 0u },
        /* A length that claims more than is there is what this reader is for: the content is not looked at. */
        { "BF3682012C", 2u, 5u, CONTEXT_CONSTRUCTED(54u), 300u },
        { "BF3682012CBF2308", 2u, 5u, CONTEXT_CONSTRUCTED(54u), 300u },
        { "8000", 1u, 2u, CONTEXT(0u), 0u },
        { "307F", 1u, 2u, URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE), 127u },
        { "808180", 1u, 3u, CONTEXT(0u), 128u },
        { "80820100", 1u, 4u, CONTEXT(0u), 256u },
        { "8083010000", 1u, 5u, CONTEXT(0u), 65536u },
        { "8084FFFFFFFF", 1u, 6u, CONTEXT(0u), 0xFFFFFFFFu },
        /* Clause 10.1: the definite form in the fewest octets; and four of them at most here. */
        { "8080", 1u, 0u, CONTEXT(0u), 0u },
        { "80817F", 1u, 0u, CONTEXT(0u), 0u },
        { "80820080", 1u, 0u, CONTEXT(0u), 0u },
        { "808201", 1u, 0u, CONTEXT(0u), 0u },
        { "80850100000000", 1u, 0u, CONTEXT(0u), 0u },
        { "80FF", 1u, 0u, CONTEXT(0u), 0u },
        /* Clause 8.1.2.4: a number of 31 and more behind '1F', base 128, no leading zero group; three groups at most. */
        { "9F1F00", 2u, 3u, CONTEXT(31u), 0u },
        { "9F7F00", 2u, 3u, CONTEXT(127u), 0u },
        { "BF810000", 3u, 4u, CONTEXT_CONSTRUCTED(128u), 0u },
        { "BFFFFF7F00", 4u, 5u, CONTEXT_CONSTRUCTED(0x1FFFFFu), 0u },
        { "5F3740", 2u, 3u, URDOS_DER_TAG(0x40u, 55u), 64u },
        { "E300", 1u, 2u, URDOS_DER_TAG(URDOS_DER_PRIVATE | 0x20u, 3u), 0u },
        { "BF", 0u, 0u, 0u, 0u },
        { "BF81", 0u, 0u, 0u, 0u },
        { "BFFFFF", 0u, 0u, 0u, 0u },
        { "BF1E00", 0u, 0u, 0u, 0u },
        { "1F00", 0u, 0u, 0u, 0u },
        { "BF800100", 0u, 0u, 0u, 0u },
        { "BFFFFFFF7F00", 0u, 0u, 0u, 0u },
    };
    size_t i;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t n;
        const uint8_t *data = at_edge(cases[i].hex, &n);
        urdos_der_tag tag = 0xFFFFFFFFu;
        uint32_t length = 0xEEEEEEEEu;
        size_t cut;

        /* The tag alone: whatever follows it, and when nothing does. */
        CHECK_EQ_U(urdos_der_in_head(data, n, &tag, NULL), cases[i].tag_octets);
        CHECK_EQ_U(tag, (cases[i].tag_octets != 0u) ? cases[i].tag : 0xFFFFFFFFu);
        tag = 0xFFFFFFFFu;
        CHECK_EQ_U(urdos_der_in_head(data, n, &tag, &length), cases[i].head_octets);
        CHECK_EQ_U(tag, (cases[i].head_octets != 0u) ? cases[i].tag : 0xFFFFFFFFu);
        CHECK_EQ_U(length, (cases[i].head_octets != 0u) ? cases[i].length : 0xEEEEEEEEu);
        /* Every cut of a header is refused, and read at the end of an array. */
        for (cut = 0u; cut < cases[i].head_octets; cut++) {
            char part[32];

            memcpy(part, cases[i].hex, 2u * cut);
            part[2u * cut] = '\0';
            data = at_edge(part, &n);
            CHECK_EQ_U(urdos_der_in_head(data, n, &tag, &length), 0u);
        }
        for (cut = 0u; cut < cases[i].tag_octets; cut++) {
            char part[32];

            memcpy(part, cases[i].hex, 2u * cut);
            part[2u * cut] = '\0';
            data = at_edge(part, &n);
            CHECK_EQ_U(urdos_der_in_head(data, n, &tag, NULL), 0u);
        }
    }
    /* No data. */
    {
        urdos_der_tag tag = 7u;
        uint32_t length = 7u;

        static const uint8_t whole_value[] = { 0x80u, 0x00u };
        static const uint8_t long_tag[] = { 0xBFu, 0x22u, 0x05u };

        CHECK(urdos_der_in_head(NULL, 0u, &tag, &length) == 0u && urdos_der_in_head(NULL, 4u, &tag, &length) == 0u);
        CHECK(urdos_der_in_head(NULL, 4u, &tag, NULL) == 0u && tag == 7u && length == 7u);
        /* No octet of data that is there all the same: nothing is read of it. */
        CHECK(urdos_der_in_head(whole_value, 0u, &tag, &length) == 0u && urdos_der_in_head(whole_value, 0u, &tag, NULL) == 0u && tag == 7u);
        /* A header that is cut among octets that would complete it: they are not read. */
        CHECK(urdos_der_in_head(whole_value, 1u, &tag, &length) == 0u && urdos_der_in_head(long_tag, 2u, &tag, &length) == 0u);
        CHECK(urdos_der_in_head(long_tag, 1u, &tag, &length) == 0u && urdos_der_in_head(long_tag, 1u, &tag, NULL) == 0u && tag == 7u && length == 7u);
    }
    /* What it reads is what the reader of whole values reads: the same tag and length, and the content right behind. */
    {
        static const char *const whole[] = { "8000", "800101", "BF2203800100", "9F7F0155", "30820000" };

        for (i = 0u; i < sizeof(whole) / sizeof(whole[0]); i++) {
            size_t n;
            const uint8_t *data = at_edge(whole[i], &n);
            urdos_der_item item;
            urdos_der_tag tag = 0u;
            uint32_t length = 0u;
            size_t at = 0u;
            size_t head = urdos_der_in_head(data, n, &tag, &length);

            if (i == 4u) {
                /* A length of zero in the long form is not DER for either. */
                CHECK(head == 0u && urdos_der_in_next(data, n, &at, &item) == URDOS_DER_IN_BAD);
            } else {
                CHECK(urdos_der_in_next(data, n, &at, &item) == URDOS_DER_IN_ITEM && head == (size_t)(item.value - item.whole));
                CHECK(tag == item.tag && length == item.length);
            }
        }
    }
}

static urdos_der_fit whole_of(const char *hex, urdos_der_tag tag, urdos_der_item *item)
{
    size_t n;
    const uint8_t *data = at_edge(hex, &n);

    return urdos_der_in_whole(data, n, tag, item);
}

static urdos_der_fit single_of(const char *hex, urdos_der_item *item)
{
    size_t n;
    const uint8_t *data = at_edge(hex, &n);

    return urdos_der_in_single(data, n, item);
}

static void test_in_whole_and_single(void)
{
    urdos_der_item item;

    /* One value under its tag and nothing else. */
    CHECK(whole_of("BF2203800155", CONTEXT_CONSTRUCTED(34u), &item) == URDOS_DER_FITS && item.length == 3u && item.value[0] == 0x80u);
    CHECK(whole_of("8000", CONTEXT(0u), &item) == URDOS_DER_FITS && item.length == 0u);
    /* Another tag: the number, the class, the form. */
    CHECK_EQ_U(whole_of("BF2203800155", CONTEXT_CONSTRUCTED(35u), &item), URDOS_DER_NOT_TYPE);
    CHECK_EQ_U(whole_of("8000", URDOS_DER_TAG(0x40u, 0u), &item), URDOS_DER_NOT_TYPE);
    CHECK_EQ_U(whole_of("8000", CONTEXT_CONSTRUCTED(0u), &item), URDOS_DER_NOT_TYPE);
    /* Nothing, one octet, a cut header, a length that claims more, an octet behind, a second value. */
    CHECK_EQ_U(whole_of("", CONTEXT(0u), &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(urdos_der_in_whole(NULL, 0u, CONTEXT(0u), &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(urdos_der_in_whole(NULL, 2u, CONTEXT(0u), &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(whole_of("80", CONTEXT(0u), &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(whole_of("BF22", CONTEXT_CONSTRUCTED(34u), &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(whole_of("8081", CONTEXT(0u), &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(whole_of("800255", CONTEXT(0u), &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(whole_of("80015500", CONTEXT(0u), &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(whole_of("8001558000", CONTEXT(0u), &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(whole_of("80810155", CONTEXT(0u), &item), URDOS_DER_NOT_DER);

    /* The one value of a content: none and two are DER and not the type, what is cut or not DER is neither. */
    CHECK(single_of("5A0102", &item) == URDOS_DER_FITS && item.tag == URDOS_DER_TAG(0x40u, 26u) && item.length == 1u);
    CHECK_EQ_U(single_of("", &item), URDOS_DER_NOT_TYPE);
    CHECK_EQ_U(urdos_der_in_single(NULL, 0u, &item), URDOS_DER_NOT_TYPE);
    CHECK_EQ_U(urdos_der_in_single(NULL, 3u, &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(single_of("5A01025A0103", &item), URDOS_DER_NOT_TYPE);
    CHECK_EQ_U(single_of("5A", &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(single_of("5A01", &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(single_of("5A0202", &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(single_of("5A01025A", &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(single_of("5A01025A05", &item), URDOS_DER_NOT_DER);
    CHECK_EQ_U(single_of("5A810102", &item), URDOS_DER_NOT_DER);
}

/* The walk over `hex` as a type of three members: [0] and [2] the type cannot be without, [1] optional between them. */
static urdos_der_fit walk_three(const char *hex, urdos_der_again again, bool *extended, unsigned *taken)
{
    static const urdos_der_tag members[] = { CONTEXT(0u), CONTEXT(1u), CONTEXT_CONSTRUCTED(2u) };
    size_t n;
    const uint8_t *data = at_edge(hex, &n);
    urdos_der_walk walk;
    urdos_der_item item;

    *extended = false;
    *taken = 0u;
    urdos_der_walk_begin(&walk, data, n);
    if (!urdos_der_walk_take(&walk, CONTEXT(0u), &item)) {
        return (walk.state == URDOS_DER_IN_BAD) ? URDOS_DER_NOT_DER : URDOS_DER_NOT_TYPE;
    }
    *taken |= 1u;
    if (urdos_der_walk_take(&walk, CONTEXT(1u), &item)) {
        *taken |= 2u;
    }
    if (!urdos_der_walk_take(&walk, CONTEXT_CONSTRUCTED(2u), &item)) {
        return (walk.state == URDOS_DER_IN_BAD) ? URDOS_DER_NOT_DER : URDOS_DER_NOT_TYPE;
    }
    *taken |= 4u;
    return urdos_der_walk_end(&walk, members, sizeof(members) / sizeof(members[0]), again, extended);
}

static void test_walk(void)
{
    static const struct {
        const char *hex;
        urdos_der_fit fit;
        unsigned taken;
        bool extended;
        bool other_form; /* a member's tag in the other form stands behind the last member */
    } cases[] = {
        /* The members in their order, the optional one there and not. */
        { "8001AA810155A200", URDOS_DER_FITS, 7u, false, false },
        { "8001AAA203800100", URDOS_DER_FITS, 5u, false, false },
        /* A member the type cannot be without is not there: at the beginning, at the end, with another in its place. */
        { "", URDOS_DER_NOT_TYPE, 0u, false, false },
        { "810155A200", URDOS_DER_NOT_TYPE, 0u, false, false },
        { "8001AA810155", URDOS_DER_NOT_TYPE, 3u, false, false },
        { "8001AA8300A200", URDOS_DER_NOT_TYPE, 1u, false, false },
        /* A member in the form its type does not have is not that member: '82' for 'A2', 'A0' for '80'. */
        { "8001AA8200", URDOS_DER_NOT_TYPE, 1u, false, false },
        { "A000A200", URDOS_DER_NOT_TYPE, 0u, false, false },
        /* The extension rule: behind the last member, members of a later version are passed over, one or several. */
        { "8001AAA2008300", URDOS_DER_FITS, 5u, true, false },
        { "8001AA810155A2008300BF7F00", URDOS_DER_FITS, 7u, true, false },
        { "8001AAA200300430020500", URDOS_DER_FITS, 5u, true, false },
        /* The same number in another class is another member. */
        { "8001AAA2004000", URDOS_DER_FITS, 5u, true, false },
        { "8001AAA200C100", URDOS_DER_FITS, 5u, true, false },
        /* A member of the type behind the last is twice or out of its order, also behind what was passed over. */
        { "8001AAA2008000", URDOS_DER_NOT_TYPE, 5u, false, false },
        { "8001AAA200810155", URDOS_DER_NOT_TYPE, 5u, false, false },
        { "8001AA810155A200810155", URDOS_DER_NOT_TYPE, 7u, false, false },
        { "8001AAA200A200", URDOS_DER_NOT_TYPE, 5u, false, false },
        { "8001AAA2008300810155", URDOS_DER_NOT_TYPE, 5u, true, false },
        /* And so is one with its class and number in the other form, 'A0', 'A1', '82': the form is no part of a tag. */
        { "8001AAA200A000", URDOS_DER_NOT_TYPE, 5u, false, true },
        { "8001AAA200A100", URDOS_DER_NOT_TYPE, 5u, false, true },
        { "8001AAA2008200", URDOS_DER_NOT_TYPE, 5u, false, true },
        { "8001AAA2008300A100", URDOS_DER_NOT_TYPE, 5u, true, true },
        /* Not DER: one octet, a cut header, a length that claims more, where a member is looked for and behind the last. */
        { "80", URDOS_DER_NOT_DER, 0u, false, false },
        { "8001", URDOS_DER_NOT_DER, 0u, false, false },
        { "8001AAA2", URDOS_DER_NOT_DER, 1u, false, false },
        { "8001AAA201", URDOS_DER_NOT_DER, 1u, false, false },
        { "8001AA81", URDOS_DER_NOT_DER, 1u, false, false },
        { "8001AAA20083", URDOS_DER_NOT_DER, 5u, false, false },
        { "8001AAA200830155AA", URDOS_DER_NOT_DER, 5u, true, false },
        { "8001AAA20083810100", URDOS_DER_NOT_DER, 5u, false, false },
        { "8001AAA2008300840200", URDOS_DER_NOT_DER, 5u, true, false },
        /* Of a member twice and something that is not DER, the one that comes first. */
        { "8001AAA200800083", URDOS_DER_NOT_TYPE, 5u, false, false },
        { "8001AAA20083008000", URDOS_DER_NOT_TYPE, 5u, true, false },
    };
    size_t i;
    urdos_der_walk walk;
    urdos_der_item item;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        bool extended = false;
        unsigned taken = 0u;
        urdos_der_fit fit = walk_three(cases[i].hex, URDOS_DER_AGAIN_BY_TAG, &extended, &taken);

        if (fit != cases[i].fit || taken != cases[i].taken || (fit == URDOS_DER_FITS && extended != cases[i].extended)) {
            URDOS_TEST_FAIL("FAILED %s:%d: walk over %s: fit %u, taken %u, extended %d\n", __FILE__, __LINE__, cases[i].hex, (unsigned)fit,
                            taken, (int)extended);
        }
        urdos_test_checks++;
        /* The looser reading differs in one thing: a member's tag in the other form is passed over like any other. */
        extended = false;
        fit = walk_three(cases[i].hex, URDOS_DER_AGAIN_BY_FORM, &extended, &taken);
        if (cases[i].other_form) {
            CHECK(fit == URDOS_DER_FITS && extended && taken == cases[i].taken);
        } else {
            CHECK(fit == cases[i].fit && taken == cases[i].taken && (fit != URDOS_DER_FITS || extended == cases[i].extended));
        }
    }
    /* What is taken is the member; what is not taken stays, and nothing is written for it. */
    {
        size_t n;
        const uint8_t *data = at_edge("8001AA810155A203800100", &n);
        urdos_der_item kept;

        urdos_der_walk_begin(&walk, data, n);
        CHECK(walk.state == URDOS_DER_IN_ITEM && walk.item.tag == CONTEXT(0u));
        memset(&item, 0x5A, sizeof(item));
        kept = item;
        CHECK(!urdos_der_walk_take(&walk, CONTEXT(1u), &item) && memcmp(&item, &kept, sizeof(item)) == 0);
        CHECK(!urdos_der_walk_take(&walk, CONTEXT_CONSTRUCTED(0u), &item) && memcmp(&item, &kept, sizeof(item)) == 0);
        CHECK(urdos_der_walk_take(&walk, CONTEXT(0u), &item) && item.length == 1u && item.value == &data[2] && item.whole == data);
        CHECK(urdos_der_walk_take(&walk, CONTEXT(1u), &item) && item.value[0] == 0x55u);
        CHECK(walk.state == URDOS_DER_IN_ITEM && walk.item.tag == CONTEXT_CONSTRUCTED(2u) && walk.item.length == 3u);
        /* Past a member, whatever it is; and the end stays the end. */
        urdos_der_walk_pass(&walk);
        CHECK(walk.state == URDOS_DER_IN_END && !urdos_der_walk_take(&walk, CONTEXT(0u), &item));
        urdos_der_walk_pass(&walk);
        CHECK(walk.state == URDOS_DER_IN_END);
        CHECK(urdos_der_walk_end(&walk, NULL, 0u, URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_FITS);
    }
    /* No content is a type with no member there; no data of a length is not DER. A walk that asks for no flag gets none. */
    urdos_der_walk_begin(&walk, NULL, 0u);
    CHECK(walk.state == URDOS_DER_IN_END && urdos_der_walk_end(&walk, NULL, 0u, URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_FITS);
    urdos_der_walk_begin(&walk, NULL, 2u);
    CHECK(walk.state == URDOS_DER_IN_BAD && !urdos_der_walk_take(&walk, CONTEXT(0u), &item));
    CHECK(urdos_der_walk_end(&walk, NULL, 0u, URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_NOT_DER);
    {
        size_t n;
        const uint8_t *data = at_edge("83008400", &n);

        /* With no member named, everything is passed over: a run of whole values of any kind. */
        urdos_der_walk_begin(&walk, data, n);
        CHECK(urdos_der_walk_end(&walk, NULL, 0u, URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_FITS && walk.state == URDOS_DER_IN_END);
        /* Members that are counted and not there: nothing is read of them, and nothing fits. */
        urdos_der_walk_begin(&walk, data, n);
        CHECK(urdos_der_walk_end(&walk, NULL, 2u, URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_NOT_TYPE);
        urdos_der_walk_begin(&walk, data, n - 1u);
        CHECK(urdos_der_walk_end(&walk, NULL, 0u, URDOS_DER_AGAIN_BY_TAG, NULL) == URDOS_DER_NOT_DER);
    }
}

static void test_single_types(void)
{
    size_t i;

    /* BOOLEAN (clauses 8.2.1 and 11.1): one octet, and TRUE is 'FF' alone. */
    {
        static const struct {
            const char *hex;
            bool fine;
            bool value;
        } cases[] = { { "00", true, false }, { "FF", true, true }, { "", false, false },   { "01", false, false },
                      { "7F", false, false }, { "FE", false, false }, { "0000", false, false }, { "FFFF", false, false } };

        for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
            size_t n;
            const uint8_t *value = at_edge(cases[i].hex, &n);
            bool got = !cases[i].value;

            CHECK(urdos_der_in_boolean(value, n, &got) == cases[i].fine && got == (cases[i].fine ? cases[i].value : !cases[i].value));
        }
        {
            bool got = true;

            CHECK(!urdos_der_in_boolean(NULL, 0u, &got) && !urdos_der_in_boolean(NULL, 1u, &got) && got);
        }
    }
    /* NULL (clause 8.8.2): no octet. */
    {
        size_t n;
        const uint8_t *value = at_edge("00", &n);

        CHECK(urdos_der_in_null(value, 0u) && urdos_der_in_null(NULL, 0u) && !urdos_der_in_null(value, 1u) && !urdos_der_in_null(value, 2u));
    }
    /* INTEGER (clause 8.3): two's complement in the fewest octets. */
    {
        static const struct {
            const char *hex;
            urdos_der_integer verdict;
            int64_t value;
        } cases[] = {
            { "00", URDOS_DER_INTEGER_VALUE, 0 },
            { "01", URDOS_DER_INTEGER_VALUE, 1 },
            { "7F", URDOS_DER_INTEGER_VALUE, 127 },
            { "0080", URDOS_DER_INTEGER_VALUE, 128 },
            { "00FF", URDOS_DER_INTEGER_VALUE, 255 },
            { "0100", URDOS_DER_INTEGER_VALUE, 256 },
            { "012C", URDOS_DER_INTEGER_VALUE, 300 },
            { "7FFFFFFF", URDOS_DER_INTEGER_VALUE, 2147483647 },
            { "0080000000", URDOS_DER_INTEGER_VALUE, 2147483648 },
            { "00FFFFFFFF", URDOS_DER_INTEGER_VALUE, 4294967295 },
            { "0100000000", URDOS_DER_INTEGER_VALUE, 4294967296 },
            { "7FFFFFFFFFFFFFFF", URDOS_DER_INTEGER_VALUE, INT64_MAX },
            { "FF", URDOS_DER_INTEGER_VALUE, -1 },
            { "80", URDOS_DER_INTEGER_VALUE, -128 },
            { "FF7F", URDOS_DER_INTEGER_VALUE, -129 },
            { "8000", URDOS_DER_INTEGER_VALUE, -32768 },
            { "FF00000000", URDOS_DER_INTEGER_VALUE, -4294967296 },
            { "8000000000000000", URDOS_DER_INTEGER_VALUE, INT64_MIN },
            /* Clause 8.3.1: one octet at least. Clause 8.3.2: the first nine bits not all zero and not all one. */
            { "", URDOS_DER_INTEGER_NOT_DER, 0 },
            { "0000", URDOS_DER_INTEGER_NOT_DER, 0 },
            { "007F", URDOS_DER_INTEGER_NOT_DER, 0 },
            { "00007F", URDOS_DER_INTEGER_NOT_DER, 0 },
            { "FFFF", URDOS_DER_INTEGER_NOT_DER, 0 },
            { "FF80", URDOS_DER_INTEGER_NOT_DER, 0 },
            { "FFFF7F", URDOS_DER_INTEGER_NOT_DER, 0 },
            { "000000000000000001", URDOS_DER_INTEGER_NOT_DER, 0 },
            /* DER, and beyond what is handed out: 2^63, -2^63 - 1, ten octets. */
            { "008000000000000000", URDOS_DER_INTEGER_BEYOND, 0 },
            { "FF7FFFFFFFFFFFFFFF", URDOS_DER_INTEGER_BEYOND, 0 },
            { "0102030405060708090A", URDOS_DER_INTEGER_BEYOND, 0 },
        };

        for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
            size_t n;
            const uint8_t *value = at_edge(cases[i].hex, &n);
            int64_t got = 77;

            CHECK(urdos_der_in_integer(value, n, &got) == cases[i].verdict && got == cases[i].value);
        }
        {
            int64_t got = 77;

            CHECK(urdos_der_in_integer(NULL, 0u, &got) == URDOS_DER_INTEGER_NOT_DER && got == 0);
            got = 77;
            CHECK(urdos_der_in_integer(NULL, 2u, &got) == URDOS_DER_INTEGER_NOT_DER && got == 0);
        }
    }
    /* OBJECT IDENTIFIER (clause 8.19.2). */
    {
        static const struct {
            const char *hex;
            bool fine;
        } cases[] = {
            { "2A", true },         /* 1.2 */
            { "2A8648", true },     /* 1.2.840 */
            { "6781120102", true }, /* 2.23.146.1.2, the arc of the certificate objects */
            { "FF7F", true },
            { "00", true },
            { "", false },
            { "80", false },       /* a subidentifier that does not end */
            { "2A86", false },     /* the last subidentifier does not end */
            { "2A8001", false },   /* a subidentifier that begins with '80': not in the fewest octets */
            { "8001", false },     /* the same, the first */
            { "2A868001", true },  /* '80' inside a subidentifier is a group of zeros */
            { "2A01800148", false },
        };

        for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
            size_t n;
            const uint8_t *value = at_edge(cases[i].hex, &n);

            CHECK(urdos_der_in_oid(value, n) == cases[i].fine);
        }
        CHECK(!urdos_der_in_oid(NULL, 0u) && !urdos_der_in_oid(NULL, 3u));
    }
}

static void test_bits(void)
{
    static const struct {
        const char *hex;
        bool named; /* DER for a bit string with named bits */
        bool plain; /* DER for one without */
        size_t count;
        uint32_t mask;
        bool beyond;
    } cases[] = {
        /* Clause 8.6.2.3: no bit is the initial octet alone, and it is zero. */
        { "00", true, true, 0u, 0u, false },
        { "01", false, false, 0u, 0u, false },
        { "07", false, false, 0u, 0u, false },
        /* Nothing at all is no bit string. */
        { "", false, false, 0u, 0u, false },
        /* Clause 8.6.2.2: 0 to 7 unused bits. */
        { "0880", false, false, 0u, 0u, false },
        { "0800", false, false, 0u, 0u, false },
        { "2780", false, false, 0u, 0u, false },
        { "FF80", false, false, 0u, 0u, false },
        /* The leading bit is bit 8 of the first octet behind the initial one (clause 8.6.2.1): named bit 0. */
        { "0780", true, true, 1u, 0x00000001u, false },
        { "0640", true, true, 2u, 0x00000002u, false },
        { "05A0", true, true, 3u, 0x00000005u, false },
        { "0001", true, true, 8u, 0x00000080u, false },
        { "00FF", true, true, 8u, 0x000000FFu, false },
        { "07FF80", true, true, 9u, 0x000001FFu, false },
        { "020004", true, true, 14u, 0x00002000u, false },
        { "0000000001", true, true, 32u, 0x80000000u, false },
        { "00FFFFFFFF", true, true, 32u, 0xFFFFFFFFu, false },
        /* Clause 11.2.2: with named bits the trailing 0 bits are gone, so the last bit is 1. Without, they may stand. */
        { "0680", false, true, 2u, 0x00000001u, false },
        { "0080", false, true, 8u, 0x00000001u, false },
        { "0000", false, true, 8u, 0x00000000u, false },
        { "0700", false, true, 1u, 0x00000000u, false },
        { "008000", false, true, 16u, 0x00000001u, false },
        { "00000000", false, true, 24u, 0x00000000u, false },
        /* Clause 11.2.1: an unused bit that is 1. */
        { "0781", false, false, 0u, 0u, false },
        { "07C0", false, false, 0u, 0u, false },
        { "01FF", false, false, 0u, 0u, false },
        { "0403", false, false, 0u, 0u, false },
        /* Bits behind the first 32: the mask has the first, and says so. */
        { "070000000080", true, true, 33u, 0x00000000u, true },
        { "00800000000001", true, true, 48u, 0x00000001u, true },
        { "000000000000", false, true, 40u, 0x00000000u, false },
        { "0000000000008000", false, true, 56u, 0x00000000u, true },
    };
    uint8_t buffer[32];
    urdos_der_out w;
    size_t i;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t n;
        const uint8_t *value = at_edge(cases[i].hex, &n);
        urdos_der_bits bits = { value, 99u };
        bool beyond = !cases[i].beyond;

        CHECK(urdos_der_in_bits(value, n, true, &bits) == cases[i].named);
        if (cases[i].named) {
            CHECK(bits.count == cases[i].count && bits.octets == value + 1 && urdos_der_bits_mask(bits, &beyond) == cases[i].mask &&
                  beyond == cases[i].beyond);
            /* Written again from the mask, a string of up to 32 named bits is the octets it was read from. */
            if (!cases[i].beyond) {
                size_t len = 0u;
                const uint8_t *data;

                urdos_der_out_begin(&w, buffer, sizeof(buffer));
                urdos_der_out_bits_mask(&w, CONTEXT(1u), cases[i].mask);
                data = urdos_der_out_data(&w, &len);
                CHECK(data != NULL && len == n + 2u && data[0] == 0x81u && data[1] == n && memcmp(&data[2], value, n) == 0);
            }
        } else {
            CHECK(bits.count == 0u);
        }
        bits.count = 99u;
        beyond = !cases[i].beyond;
        CHECK(urdos_der_in_bits(value, n, false, &bits) == cases[i].plain);
        if (cases[i].plain) {
            CHECK(bits.count == cases[i].count && bits.octets == value + 1 && urdos_der_bits_mask(bits, &beyond) == cases[i].mask &&
                  beyond == cases[i].beyond);
            /* Without asking whether there is more. */
            CHECK(urdos_der_bits_mask(bits, NULL) == cases[i].mask);
        } else {
            CHECK(bits.count == 0u);
        }
    }
    {
        urdos_der_bits bits = { buffer, 5u };

        static const uint8_t inside[] = { 0x00u, 0x00u, 0x80u };

        urdos_der_bits nowhere = { NULL, 40u };
        bool beyond = true;

        CHECK(!urdos_der_in_bits(NULL, 0u, true, &bits) && bits.octets == NULL && bits.count == 0u);
        CHECK(!urdos_der_in_bits(NULL, 2u, false, &bits));
        /* Bits that are counted and not there are none. */
        CHECK(urdos_der_bits_mask(nowhere, &beyond) == 0u && !beyond && urdos_der_bits_mask(nowhere, NULL) == 0u);
        /* No octet of a content that lies among others: nothing of them is read as it. */
        CHECK(!urdos_der_in_bits(&inside[1], 0u, false, &bits) && bits.count == 0u && !urdos_der_in_bits(&inside[1], 0u, true, &bits));
    }

    /* Written from a table of bits (clauses 11.2.1 and 11.2.2): the trailing 0 bits left out, the unused bits 0. */
    {
        static const struct {
            const char *octets;
            size_t count;
            const char *der;
        } written[] = {
            { "80", 8u, "81020780" },
            { "80", 1u, "81020780" },
            { "A0", 3u, "810205A0" },
            { "A000", 16u, "810205A0" },
            { "FF", 3u, "810205E0" },     /* what the last octet holds behind the count is not of the value */
            { "FFFF", 9u, "810307FF80" },
            { "0001", 16u, "8103000001" },
            { "0000", 16u, "810100" },    /* clause 11.2.2, NOTE 2: no 1 bit is the initial octet alone */
            { "0000", 13u, "810100" },
            { "FF", 0u, "810100" },
            { "", 0u, "810100" },
            { "00000000000000000001", 80u, "810B0000000000000000000001" },
        };

        for (i = 0u; i < sizeof(written) / sizeof(written[0]); i++) {
            size_t n;
            const uint8_t *octets = at_edge(written[i].octets, &n);
            urdos_der_bits bits = { octets, written[i].count };

            urdos_der_out_begin(&w, buffer, sizeof(buffer));
            urdos_der_out_bits(&w, CONTEXT(1u), bits);
            CHECK(is(&w, written[i].der));
        }
    }
    /* Bits from nowhere, and no room: each capacity below the value's size makes the output void, its size holds it. */
    {
        urdos_der_bits nowhere = { NULL, 3u };
        urdos_der_bits none = { NULL, 0u };
        size_t len = 0u;
        size_t capacity;

        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        urdos_der_out_bits(&w, CONTEXT(1u), nowhere);
        CHECK(urdos_der_out_data(&w, &len) == NULL);
        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        urdos_der_out_bits(&w, CONTEXT(1u), none);
        CHECK(is(&w, "810100"));
        for (capacity = 0u; capacity <= 7u; capacity++) {
            urdos_der_out_begin(&w, &buffer[sizeof(buffer) - capacity], capacity);
            urdos_der_out_bits_mask(&w, CONTEXT(1u), 0x80000001u);
            CHECK((capacity == 7u) ? is(&w, "81050080000001") : urdos_der_out_data(&w, &len) == NULL);
        }
    }
    /* From a mask: every single bit, read back; none; all. */
    for (i = 0u; i < 32u; i++) {
        uint32_t mask = (uint32_t)1u << i;
        size_t len = 0u;
        const uint8_t *data;
        urdos_der_bits bits;

        urdos_der_out_begin(&w, buffer, sizeof(buffer));
        urdos_der_out_bits_mask(&w, CONTEXT(1u), mask);
        data = urdos_der_out_data(&w, &len);
        CHECK(data != NULL && len == 3u + i / 8u + 1u && data[2] == 7u - i % 8u && data[len - 1u] == (0x80u >> (i % 8u)));
        CHECK(data != NULL && urdos_der_in_bits(&data[2], len - 2u, true, &bits) && bits.count == i + 1u && urdos_der_bits_mask(bits, NULL) == mask);
    }
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_bits_mask(&w, CONTEXT(1u), 0u);
    CHECK(is(&w, "810100"));
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_bits_mask(&w, CONTEXT(1u), 0xFFFFFFFFu);
    CHECK(is(&w, "810500FFFFFFFF"));
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_bits_mask(&w, CONTEXT(1u), 0x00000005u);
    CHECK(is(&w, "810205A0"));
}

static void test_out_additions(void)
{
    uint8_t buffer[24];
    urdos_der_out w;
    size_t len = 0u;
    size_t mark;
    uint8_t *room;

    /* BOOLEAN (clauses 8.2.1 and 11.1). */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_boolean(&w, CONTEXT(1u), true);
    CHECK(is(&w, "8101FF"));
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_boolean(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 1u), false);
    CHECK(is(&w, "010100"));
    urdos_der_out_begin(&w, buffer, 2u);
    urdos_der_out_boolean(&w, CONTEXT(1u), true);
    CHECK(urdos_der_out_data(&w, &len) == NULL && len == 0u);

    /* Refusing: the output is void, and stays void whatever is written after. */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_value(&w, CONTEXT(0u), (const uint8_t *)"\x01", 1u);
    CHECK(is(&w, "800101"));
    urdos_der_out_refuse(&w);
    len = 9u;
    CHECK(urdos_der_out_data(&w, &len) == NULL && len == 0u);
    urdos_der_out_value(&w, CONTEXT(0u), (const uint8_t *)"\x01", 1u);
    CHECK(urdos_der_out_data(&w, &len) == NULL && urdos_der_out_room(&w, 1u) == NULL);

    /* Room: octets of zero where they belong, a place that can be written, and the value around them as it was. */
    memset(buffer, 0xEE, sizeof(buffer));
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_value(&w, CONTEXT(2u), (const uint8_t *)"\x09", 1u);
    mark = urdos_der_out_mark(&w);
    room = urdos_der_out_room(&w, 4u);
    CHECK(room == &buffer[sizeof(buffer) - 7u] && urdos_der_out_mark(&w) == sizeof(buffer) - 7u);
    urdos_der_out_head(&w, URDOS_DER_TAG(0x40u, 55u), mark);
    CHECK(is(&w, "5F370400000000820109"));
    if (room != NULL) {
        memcpy(room, "\xA1\xA2\xA3\xA4", 4u);
    }
    CHECK(is(&w, "5F3704A1A2A3A4820109") && buffer[sizeof(buffer) - 11u] == 0xEEu);
    /* Room of nothing is a place and changes nothing; room for more than is left makes the output void. */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    room = urdos_der_out_room(&w, 0u);
    CHECK(room == &buffer[sizeof(buffer)] && urdos_der_out_mark(&w) == sizeof(buffer));
    room = urdos_der_out_room(&w, sizeof(buffer));
    CHECK(room == buffer && urdos_der_out_mark(&w) == 0u && buffer[0] == 0u && buffer[sizeof(buffer) - 1u] == 0u);
    CHECK(urdos_der_out_room(&w, 0u) == buffer);
    CHECK(urdos_der_out_room(&w, 1u) == NULL && urdos_der_out_data(&w, &len) == NULL);
    urdos_der_out_begin(&w, buffer, 3u);
    CHECK(urdos_der_out_room(&w, 4u) == NULL && urdos_der_out_data(&w, &len) == NULL);
    urdos_der_out_begin(&w, NULL, 8u);
    CHECK(urdos_der_out_room(&w, 1u) == NULL && urdos_der_out_room(&w, 0u) == NULL);
}

/* RFC 3629 clause 4: each row of the syntax from both sides. */
static void test_utf8(void)
{
    static const struct {
        const char *hex;
        size_t octets; /* of the character at its beginning; 0: none */
    } cases[] = {
        { "00", 1u },       { "41", 1u },       { "7F", 1u },       { "C280", 2u },     { "DFBF", 2u },     { "E0A080", 3u },
        { "E0BFBF", 3u },   { "E18080", 3u },   { "ECBFBF", 3u },   { "ED8080", 3u },   { "ED9FBF", 3u },   { "EE8080", 3u },
        { "EFBFBF", 3u },   { "F0908080", 4u }, { "F0BFBFBF", 4u }, { "F1808080", 4u }, { "F3BFBFBF", 4u }, { "F4808080", 4u },
        { "F48FBFBF", 4u },
        /* A tail with no head, the two heads that would be a longer form of ASCII, heads beyond 'F4'. */
        { "80", 0u },       { "BF", 0u },       { "C080", 0u },     { "C1BF", 0u },     { "F5808080", 0u }, { "F8808080", 0u },
        { "FF", 0u },
        /* A second octet outside its row: a longer form ('E0', 'F0'), a surrogate ('ED'), beyond U+10FFFF ('F4'). */
        { "C27F", 0u },     { "C2C0", 0u },     { "DF7F", 0u },     { "E09FBF", 0u },   { "E0C080", 0u },   { "E17F80", 0u },
        { "EDA080", 0u },   { "EDBFBF", 0u },   { "EE7F80", 0u },   { "F08FBFBF", 0u }, { "F0C08080", 0u }, { "F17F8080", 0u },
        { "F4908080", 0u }, { "F47F8080", 0u },
        /* A later tail outside '80' to 'BF'. */
        { "E0A07F", 0u },   { "E0A0C0", 0u },   { "E180C0", 0u },   { "F090807F", 0u }, { "F0907F80", 0u }, { "F09080C0", 0u },
        { "F48F80C0", 0u },
    };
    size_t i;
    size_t characters;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t n;
        const uint8_t *s = at_edge(cases[i].hex, &n);
        size_t cut;

        CHECK_EQ_U(urdos_utf8_character(s, n), cases[i].octets);
        characters = 99u;
        CHECK(urdos_utf8(s, n, &characters) == (cases[i].octets != 0u) && characters == ((cases[i].octets != 0u) ? 1u : 99u));
        /* A character that is cut is none, read at the end of an array. */
        for (cut = 0u; cut < n; cut++) {
            char part[16];
            size_t m;
            const uint8_t *short_s;

            memcpy(part, cases[i].hex, 2u * cut);
            part[2u * cut] = '\0';
            short_s = at_edge(part, &m);
            CHECK(urdos_utf8_character(short_s, m) == 0u || (cases[i].octets == 0u && m > 0u && urdos_utf8_character(short_s, m) <= m));
            if (cases[i].octets != 0u && cut > 0u) {
                CHECK(!urdos_utf8(short_s, m, NULL));
            }
        }
    }
    /* A string: 'A', U+00E9, U+20AC, U+1F600 are four characters in ten octets; and one bad octet anywhere spoils it. */
    {
        size_t n;
        const uint8_t *s = at_edge("41C3A9E282ACF09F9880", &n);
        uint8_t copy[10];

        characters = 0u;
        CHECK(urdos_utf8(s, n, &characters) && characters == 4u && urdos_utf8(s, n, NULL));
        CHECK(urdos_utf8_character(s, n) == 1u && urdos_utf8_character(&s[1], n - 1u) == 2u && urdos_utf8_character(&s[3], n - 3u) == 3u &&
              urdos_utf8_character(&s[6], n - 6u) == 4u);
        for (i = 0u; i < n; i++) {
            memcpy(copy, s, n);
            copy[i] = 0xFFu;
            characters = 99u;
            CHECK(!urdos_utf8(copy, n, &characters) && characters == 99u);
        }
        for (i = 1u; i < n; i++) {
            bool whole = i == 1u || i == 3u || i == 6u;

            CHECK(urdos_utf8(s, i, NULL) == whole);
        }
    }
    /* Nothing is a string of no character; octets from nowhere are none. */
    characters = 99u;
    CHECK(urdos_utf8(NULL, 0u, &characters) && characters == 0u);
    CHECK(!urdos_utf8(NULL, 1u, &characters) && urdos_utf8_character(NULL, 0u) == 0u && urdos_utf8_character(NULL, 3u) == 0u);
    {
        size_t n;
        const uint8_t *s = at_edge("41", &n);

        CHECK(urdos_utf8(s, 0u, &characters) && characters == 0u && urdos_utf8_character(s, 0u) == 0u);
    }
}

static void test_der_shared(void)
{
    test_in_head();
    test_in_whole_and_single();
    test_walk();
    test_single_types();
    test_bits();
    test_out_additions();
    test_utf8();
}

/* An encoder that writes every kind of value: what the counted and windowed passes are held to. */
static void encode_sample(urdos_der_out *w)
{
    static uint8_t payload[600];
    static const uint8_t flags[2] = { 0xA0u, 0x40u };
    urdos_der_bits bits = { flags, 10u };
    size_t outer = urdos_der_out_mark(w);
    size_t inner;
    unsigned i;

    for (i = 0u; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)(i * 7u + 3u);
    }
    urdos_der_out_boolean(w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 5u), true);
    urdos_der_out_bits(w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 4u), bits);
    urdos_der_out_unsigned(w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 3u), 0x80u); /* a leading zero octet: the pass reads back */
    urdos_der_out_unsigned(w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 2u), 0x1234u);
    inner = urdos_der_out_mark(w);
    urdos_der_out_value(w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 1u), payload, sizeof(payload));
    urdos_der_out_value(w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), payload, 3u);
    urdos_der_out_head(w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 0u), inner);
    urdos_der_out_head(w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 45u), outer);
}

/*
 * The counted and windowed passes (core/src/isdr.c hands a long response out with them, a window per GET RESPONSE): the
 * count is the whole pass's length, and windows of any size at any place put together are the whole pass's octets.
 */
static void test_count_and_window(void)
{
    static uint8_t whole_buffer[1024];
    static uint8_t pieces[1024];
    static const size_t sizes[] = { 1u, 7u, 256u, 0u };
    urdos_der_out w;
    const uint8_t *whole;
    size_t whole_len = 0u;
    size_t total;
    size_t s;

    urdos_der_out_begin(&w, whole_buffer, sizeof(whole_buffer));
    encode_sample(&w);
    whole = urdos_der_out_data(&w, &whole_len);
    CHECK(whole != NULL && whole_len > 600u);
    urdos_der_out_count(&w);
    encode_sample(&w);
    total = urdos_der_out_length(&w);
    CHECK(w.ok && total == whole_len && urdos_der_out_data(&w, &total) == NULL);
    total = whole_len;
    for (s = 0u; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
        size_t size = (sizes[s] == 0u) ? total : sizes[s];
        size_t from;

        memset(pieces, 0xEE, sizeof(pieces));
        for (from = 0u; from < total; from += size) {
            size_t len = (total - from < size) ? total - from : size;

            urdos_der_out_window(&w, &pieces[from], len, total, from);
            encode_sample(&w);
            CHECK(w.ok && urdos_der_out_length(&w) == total);
        }
        CHECK(memcmp(pieces, whole, total) == 0);
    }
    /* A window that is not inside the value, and room asked for in a counted pass, make the pass void. */
    urdos_der_out_window(&w, pieces, 10u, total, total - 5u);
    CHECK(!w.ok);
    urdos_der_out_window(&w, NULL, 10u, total, 0u);
    CHECK(!w.ok);
    urdos_der_out_count(&w);
    CHECK(urdos_der_out_room(&w, 4u) == NULL && !w.ok);
}

void test_der_out(void)
{
    test_der_in();
    test_der_shared();
    test_count_and_window();

    uint8_t buffer[400];
    uint8_t long_value[200];
    urdos_der_out w;
    urdos_der reader;
    size_t mark;
    size_t len = 0u;
    const uint8_t *data;
    size_t cap;

    memset(long_value, 0x5A, sizeof(long_value));

    /* A primitive value, and nothing. */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), (const uint8_t *)"\x01\x02", 2u);
    CHECK(is(&w, "80020102"));
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 1u), NULL, 0u);
    CHECK(is(&w, "8100"));

    /* A tag number of 31 and more goes behind '1F' in base 128: 'BF22' is [34] constructed, 'BF8101' would be [129]. */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    mark = urdos_der_out_mark(&w);
    urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 34u), mark);
    CHECK(is(&w, "BF2200"));
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 31u), (const uint8_t *)"\x07", 1u);
    CHECK(is(&w, "9F1F0107"));
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 129u), NULL, 0u);
    CHECK(is(&w, "BF810100"));
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_APPLICATION_CONSTRUCTED, 0x4000u), NULL, 0u);
    CHECK(is(&w, "7F81800000"));
    /* A tag number beyond 21 bits is what the reader refuses too. */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0x200000u), NULL, 0u);
    CHECK(urdos_der_out_data(&w, &len) == NULL && len == 0u);

    /* The length: 127 in one octet, 128 as '81 80', 256 as '82 01 00'. */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 4u), long_value, 127u);
    data = urdos_der_out_data(&w, &len);
    CHECK(data != NULL && len == 129u && data[0] == 0x04u && data[1] == 0x7Fu);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL, 4u), long_value, 128u);
    data = urdos_der_out_data(&w, &len);
    CHECK(data != NULL && len == 131u && data[1] == 0x81u && data[2] == 0x80u);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    mark = urdos_der_out_mark(&w);
    urdos_der_out_raw(&w, long_value, 200u);
    urdos_der_out_raw(&w, long_value, 56u);
    urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE), mark);
    data = urdos_der_out_data(&w, &len);
    CHECK(data != NULL && len == 260u && data[0] == 0x30u && data[1] == 0x82u && data[2] == 0x01u && data[3] == 0x00u);

    /* INTEGER in its shortest form: 0, 127, 128 with its zero octet, 256, the largest. */
    {
        static const struct {
            uint32_t value;
            const char *hex;
        } integers[] = { { 0u, "020100" },      { 127u, "02017F" },         { 128u, "02020080" },         { 255u, "020200FF" },
                         { 256u, "02020100" },  { 32767u, "02027FFF" },     { 32768u, "0203008000" },     { 0x7FFFFFFFu, "02047FFFFFFF" },
                         { 0x80000000u, "02050080000000" }, { 0xFFFFFFFFu, "020500FFFFFFFF" } };
        unsigned i;

        for (i = 0u; i < sizeof(integers) / sizeof(integers[0]); i++) {
            uint32_t back = 0u;

            urdos_der_out_begin(&w, buffer, sizeof(buffer));
            urdos_der_out_unsigned(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_INTEGER), integers[i].value);
            CHECK(is(&w, integers[i].hex));
            data = urdos_der_out_data(&w, &len);
            CHECK(data != NULL && urdos_der_unsigned(&data[2], (uint32_t)len - 2u, 0xFFFFFFFFu, &back) && back == integers[i].value);
        }
    }

    /* Nested, the members written last to first: SEQUENCE { [0] 01, [1] { INTEGER 5 } }. The tree's reader takes it. */
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    mark = urdos_der_out_mark(&w);
    {
        size_t inner = urdos_der_out_mark(&w);

        urdos_der_out_unsigned(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_INTEGER), 5u);
        urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 1u), inner);
    }
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), (const uint8_t *)"\x01", 1u);
    urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE), mark);
    CHECK(is(&w, "3008800101A103020105"));
    data = urdos_der_out_data(&w, &len);
    urdos_der_begin(&reader);
    seen = 0u;
    CHECK(data != NULL && urdos_der_feed(&reader, data, len, count, NULL) && urdos_der_between(&reader) && seen == 4u);

    /* No room: every capacity below what the value takes is refused, the exact one is not; nothing is written before the buffer. */
    for (cap = 0u; cap <= 10u; cap++) {
        uint8_t guarded[12];

        memset(guarded, 0xEE, sizeof(guarded));
        urdos_der_out_begin(&w, &guarded[1], cap);
        mark = urdos_der_out_mark(&w);
        urdos_der_out_unsigned(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL, URDOS_DER_INTEGER), 5u);
        urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), (const uint8_t *)"\x01\x02\x03", 3u);
        urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE), mark);
        data = urdos_der_out_data(&w, &len);
        CHECK((cap >= 10u) == (data != NULL));
        CHECK(guarded[0] == 0xEEu && guarded[11] == 0xEEu);
    }
    /* A refusal stays: what is written after it does not make the output good again. */
    urdos_der_out_begin(&w, buffer, 1u);
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), (const uint8_t *)"\x01", 1u);
    urdos_der_out_begin(&w, buffer, 2u);
    urdos_der_out_raw(&w, long_value, 3u);
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), NULL, 0u);
    CHECK(urdos_der_out_data(&w, &len) == NULL);
    /* No buffer, octets from nowhere, a mark that is not one. */
    urdos_der_out_begin(&w, NULL, 10u);
    urdos_der_out_value(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), NULL, 0u);
    CHECK(urdos_der_out_data(&w, &len) == NULL);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_raw(&w, NULL, 1u);
    CHECK(urdos_der_out_data(&w, &len) == NULL);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_raw(&w, long_value, 4u);
    urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), urdos_der_out_mark(&w) - 1u);
    CHECK(urdos_der_out_data(&w, &len) == NULL);
    urdos_der_out_begin(&w, buffer, sizeof(buffer));
    urdos_der_out_head(&w, URDOS_DER_TAG(URDOS_DER_CONTEXT, 0u), sizeof(buffer) + 1u);
    CHECK(urdos_der_out_data(&w, &len) == NULL);
}
