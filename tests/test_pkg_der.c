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
 * UrdOS tests: the DER reader of the package interpreter (core/src/pkg_der.c). A second reader
 * in this file takes a whole buffer and goes down it by recursion; the card's reader has to
 * tell the same story for the same bytes however they are cut into pieces. The limits are those
 * of ITU-T X.690 (02/2021): clause 8.1.2.4 for a tag number, clauses 8.1.3 and 10.1 for a
 * length, clause 8.3.2 for an INTEGER.
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/package.h"

typedef struct {
    char text[16384];
    size_t len;
    /* The pieces of a long value, as they come. */
    uint32_t piece_next;
    uint32_t piece_sum;
    /* Verdicts to give: at the n-th event (from 1), and for a tag to pass over. */
    unsigned events;
    unsigned stop_at;
    urdos_der_tag pass;
    bool pass_set;
} story;

#if defined(__GNUC__)
__attribute__((format(printf, 2, 3)))
#endif
static void say(story *s, const char *format, ...)
{
    va_list args;
    int wrote;

    va_start(args, format);
    wrote = vsnprintf(&s->text[s->len], sizeof(s->text) - s->len, format, args);
    va_end(args);
    if (wrote > 0 && (size_t)wrote < sizeof(s->text) - s->len) {
        s->len += (size_t)wrote;
    }
}

static uint32_t sum_of(const uint8_t *data, uint32_t size, uint32_t sum)
{
    for (uint32_t i = 0; i < size; i++) {
        sum = sum * 31u + data[i];
    }
    return sum;
}

/* ---- the test's own reader: a whole buffer, by recursion ---- */

/* origin: where data begins, counted from the first octet of the value at depth 1 it is in. */
static urdos_der_error ref_read(const uint8_t *data, size_t size, unsigned depth, unsigned long origin, story *s)
{
    size_t at = 0;

    while (at < size) {
        unsigned long began = (depth == 1u) ? 0u : origin + (unsigned long)at;
        size_t began_at = at;
        unsigned long content;
        uint8_t first = data[at++];
        uint32_t number = first & 0x1Fu;
        uint32_t length;
        urdos_der_tag tag;

        if (number == 0x1Fu) {
            unsigned groups = 0;

            number = 0;
            for (;;) {
                uint8_t octet;

                if (at == size) {
                    return URDOS_DER_OVERRUN;
                }
                octet = data[at++];
                if ((groups == 0u && (octet & 0x7Fu) == 0u) || groups == 3u) {
                    return URDOS_DER_BAD_TAG;
                }
                number = (number << 7) | (octet & 0x7Fu);
                groups++;
                if ((octet & 0x80u) == 0u) {
                    break;
                }
            }
            if (number < 31u) {
                return URDOS_DER_BAD_TAG;
            }
        }
        tag = URDOS_DER_TAG(first & 0xE0u, number);
        if (at == size) {
            return URDOS_DER_OVERRUN;
        }
        length = data[at++];
        if (length == 0x80u) {
            return URDOS_DER_BAD_LENGTH;
        }
        if (length > 0x80u) {
            unsigned octets = length & 0x7Fu;

            if (octets > 4u) {
                return URDOS_DER_BAD_LENGTH;
            }
            length = 0;
            for (unsigned i = 0; i < octets; i++) {
                if (at == size) {
                    return URDOS_DER_OVERRUN;
                }
                if (i == 0u && data[at] == 0x00u) {
                    return URDOS_DER_BAD_LENGTH;
                }
                length = (length << 8) | data[at++];
            }
            if (length < 0x80u) {
                return URDOS_DER_BAD_LENGTH;
            }
        }
        if (length > size - at) {
            return URDOS_DER_OVERRUN;
        }
        /* Where the content begins: at depth 1 the count starts with this value's own tag. */
        content = (depth == 1u) ? (unsigned long)(at - (size_t)began_at) : origin + (unsigned long)at;
        if ((first & 0x20u) != 0u) {
            urdos_der_error error;

            say(s, "E%u %08lX %lu @%lu\n", depth, (unsigned long)tag, (unsigned long)length, began);
            if (s->pass_set && tag == s->pass) {
                at += length;
                continue;
            }
            if (depth == URDOS_DER_DEPTH + 1u) {
                return URDOS_DER_TOO_DEEP;
            }
            error = ref_read(&data[at], length, depth + 1u, content, s);
            if (error != URDOS_DER_FINE) {
                return error;
            }
            say(s, "L%u %08lX @%lu\n", depth, (unsigned long)tag, began);
        } else {
            say(s, "%c%u %08lX %lu %08lX @%lu\n", (length > URDOS_DER_WHOLE) ? 'P' : 'V', depth, (unsigned long)tag, (unsigned long)length,
                (unsigned long)sum_of(&data[at], length, 0), began);
        }
        at += length;
    }
    return URDOS_DER_FINE;
}

/* ---- the card's reader, telling the same story ---- */

static urdos_der_verdict sink(void *context, const urdos_der_event *event)
{
    story *s = context;

    s->events++;
    if (s->stop_at != 0u && s->events == s->stop_at) {
        return URDOS_DER_STOP;
    }
    switch (event->kind) {
    case URDOS_DER_ENTER:
        say(s, "E%u %08lX %lu @%lu\n", (unsigned)event->depth, (unsigned long)event->tag, (unsigned long)event->length,
            (unsigned long)event->offset);
        CHECK(event->data == NULL && event->size == 0u);
        return (s->pass_set && event->tag == s->pass) ? URDOS_DER_SKIP : URDOS_DER_GO;
    case URDOS_DER_LEAVE:
        say(s, "L%u %08lX @%lu\n", (unsigned)event->depth, (unsigned long)event->tag, (unsigned long)event->offset);
        return URDOS_DER_GO;
    case URDOS_DER_VALUE:
        CHECK(event->size == event->length && event->length <= URDOS_DER_WHOLE);
        say(s, "V%u %08lX %lu %08lX @%lu\n", (unsigned)event->depth, (unsigned long)event->tag, (unsigned long)event->length,
            (unsigned long)sum_of(event->data, event->size, 0), (unsigned long)event->offset);
        return URDOS_DER_GO;
    default:
        /* The pieces of one value follow one another, none is empty, and the last one says so. */
        CHECK(event->kind == URDOS_DER_PIECE && event->length > URDOS_DER_WHOLE && event->size > 0u);
        CHECK_EQ_U(event->at, s->piece_next);
        s->piece_sum = sum_of(event->data, event->size, (event->at == 0u) ? 0u : s->piece_sum);
        s->piece_next = event->at + event->size;
        CHECK(event->last == (s->piece_next == event->length));
        if (event->last) {
            say(s, "P%u %08lX %lu %08lX @%lu\n", (unsigned)event->depth, (unsigned long)event->tag, (unsigned long)event->length,
                (unsigned long)s->piece_sum, (unsigned long)event->offset);
            s->piece_next = 0;
        }
        return URDOS_DER_GO;
    }
}

static story told, expected;
static urdos_der reader;

/* Read the bytes in pieces of the given size (0: all at once) and say how the reader ended. */
static urdos_der_error read_in(const uint8_t *data, size_t size, size_t piece, size_t first_piece)
{
    size_t at = 0;
    urdos_der_tag pass = told.pass;
    bool pass_set = told.pass_set;
    unsigned stop_at = told.stop_at;

    memset(&told, 0, sizeof(told));
    told.pass = pass;
    told.pass_set = pass_set;
    told.stop_at = stop_at;
    urdos_der_begin(&reader);
    while (at < size) {
        size_t take = (at == 0u && first_piece != 0u) ? first_piece : ((piece == 0u) ? size : piece);
        bool went_on;

        if (take > size - at) {
            take = size - at;
        }
        went_on = urdos_der_feed(&reader, &data[at], take, sink, &told);
        CHECK(went_on == (reader.error == URDOS_DER_FINE));
        if (!went_on) {
            /* A reader that has given up takes nothing more. */
            CHECK(!urdos_der_feed(&reader, data, 1, sink, &told));
            break;
        }
        at += take;
    }
    return (urdos_der_error)reader.error;
}

/* The same story from the test's reader and from the card's, whole, octet by octet and cut in two at every place. */
static void same_story(const char *hex, urdos_der_error error)
{
    static uint8_t data[4096];
    size_t size = hex_bytes(hex, data, sizeof(data));
    urdos_der_error ref;

    CHECK(size > 0u);
    memset(&expected, 0, sizeof(expected));
    expected.pass = told.pass;
    expected.pass_set = told.pass_set;
    ref = ref_read(data, size, 1, 0, &expected);
    CHECK_EQ_U(ref, error);
    CHECK_EQ_U(read_in(data, size, 0, 0), error);
    CHECK(strcmp(told.text, expected.text) == 0);
    if (error == URDOS_DER_FINE) {
        CHECK(urdos_der_between(&reader));
    } else {
        CHECK(!urdos_der_between(&reader));
    }
    CHECK_EQ_U(read_in(data, size, 1, 0), error);
    CHECK(strcmp(told.text, expected.text) == 0);
    for (size_t cut = 1; cut < size; cut++) {
        CHECK_EQ_U(read_in(data, size, 0, cut), error);
        if (strcmp(told.text, expected.text) != 0) {
            CHECK(false);
            printf("  cut at %zu of %s\n", cut, hex);
            break;
        }
    }
}

static void test_structures(void)
{
    /* An element as a package has them: a header, an identifier, a list, a value of every class. */
    same_story("A0 1B A0 05 80 00 81 01 04 81 02 67 81 A2 0E A1 0C 82 02 41 21 83 02 3F 00 C6 02 01 0A", URDOS_DER_FINE);
    /* Two values side by side, the second empty; a primitive that stands by itself. */
    same_story("A1 03 80 01 FF AA 00 85 00", URDOS_DER_FINE);
    /* Universal, application and private tags; an empty value inside. */
    same_story("30 0C 02 01 05 06 03 67 81 0F 62 00 C7 00", URDOS_DER_FINE);
    /* A value that is the last of the value it is in, which is the last of its own: both end at one octet. */
    same_story("A0 08 A1 06 A2 04 A3 02 80 00 81 00", URDOS_DER_FINE);
}

static void test_tags(void)
{
    /* The short form goes to 30; the long form holds 31 and up in groups of seven bits, three groups at most. */
    same_story("9E 00", URDOS_DER_FINE);
    same_story("9F 1F 00", URDOS_DER_FINE);
    same_story("9F 7F 00", URDOS_DER_FINE);
    same_story("9F 81 00 00", URDOS_DER_FINE);
    same_story("BF 22 02 80 00", URDOS_DER_FINE);
    same_story("9F FF 7F 00", URDOS_DER_FINE);
    same_story("9F 81 80 00 00", URDOS_DER_FINE);
    same_story("9F FF FF 7F 00", URDOS_DER_FINE);
    /* A number the short form holds, written long. */
    same_story("9F 1E 00", URDOS_DER_BAD_TAG);
    same_story("9F 00 00", URDOS_DER_BAD_TAG);
    /* A leading group of zeros. */
    same_story("9F 80 1F 00", URDOS_DER_BAD_TAG);
    /* A fourth group. */
    same_story("9F 81 80 80 00 00", URDOS_DER_BAD_TAG);
    /* The tag keeps its class, its form and its number apart. */
    CHECK_EQ_U(read_in((const uint8_t *)"\xBF\x22\x00", 3, 0, 0), URDOS_DER_FINE);
    CHECK(strcmp(told.text, "E1 A0000022 0 @0\nL1 A0000022 @0\n") == 0);
    CHECK_EQ_U(read_in((const uint8_t *)"\x62\x00", 2, 0, 0), URDOS_DER_FINE);
    CHECK(strcmp(told.text, "E1 60000002 0 @0\nL1 60000002 @0\n") == 0);
    CHECK_EQ_U(read_in((const uint8_t *)"\xC6\x00", 2, 0, 0), URDOS_DER_FINE);
    CHECK(strcmp(told.text, "V1 C0000006 0 00000000 @0\n") == 0);
}

/* A primitive value of the given length under tag '80', with its length written in the given octets. */
static size_t value_of(uint8_t *into, uint32_t length, const char *length_hex)
{
    size_t at = 0;

    into[at++] = 0x80u;
    at += hex_bytes(length_hex, &into[at], 8);
    for (uint32_t i = 0; i < length; i++) {
        into[at++] = (uint8_t)(i * 7u + 1u);
    }
    return at;
}

static void test_lengths(void)
{
    static uint8_t data[70000];
    size_t size;

    /* The short form to 127, then as few octets as hold the length (X.690 clause 10.1). */
    static const struct {
        uint32_t length;
        const char *octets;
        urdos_der_error error;
    } rows[] = {
        { 0, "00", URDOS_DER_FINE },          { 127, "7F", URDOS_DER_FINE },       { 128, "81 80", URDOS_DER_FINE },
        { 255, "81 FF", URDOS_DER_FINE },     { 256, "82 01 00", URDOS_DER_FINE }, { 65535, "82 FF FF", URDOS_DER_FINE },
        { 65536, "83 01 00 00", URDOS_DER_FINE },
        /* Not the fewest octets. */
        { 127, "81 7F", URDOS_DER_BAD_LENGTH },    { 0, "81 00", URDOS_DER_BAD_LENGTH },       { 128, "82 00 80", URDOS_DER_BAD_LENGTH },
        { 256, "83 00 01 00", URDOS_DER_BAD_LENGTH }, { 1, "84 00 00 00 01", URDOS_DER_BAD_LENGTH },
        /* The indefinite form, and more octets than 32 bits take. */
        { 0, "80", URDOS_DER_BAD_LENGTH },         { 0, "85 01 00 00 00 00", URDOS_DER_BAD_LENGTH },
        /* Five octets whose last four alone would be a length. */
        { 0, "85 01 00 00 00 80", URDOS_DER_BAD_LENGTH },
    };

    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        size = value_of(data, rows[i].length, rows[i].octets);
        CHECK_EQ_U(read_in(data, size, 0, 0), rows[i].error);
        if (rows[i].error == URDOS_DER_FINE) {
            char line[64];

            (void)snprintf(line, sizeof(line), "%c1 80000000 %lu %08lX @0\n", (rows[i].length > URDOS_DER_WHOLE) ? 'P' : 'V',
                           (unsigned long)rows[i].length, (unsigned long)sum_of(&data[size - rows[i].length], rows[i].length, 0));
            CHECK(strcmp(told.text, line) == 0);
            CHECK(urdos_der_between(&reader));
            /* The same in pieces of 1, of 100 and of 1000 octets. */
            for (size_t piece = 1; piece <= 1000u; piece *= 10u) {
                if (piece != 10u) {
                    CHECK_EQ_U(read_in(data, size, piece, 0), URDOS_DER_FINE);
                    CHECK(strcmp(told.text, line) == 0);
                }
            }
        } else {
            CHECK(told.text[0] == '\0');
        }
    }
    /* Four octets of length are read; the value need not come. */
    CHECK_EQ_U(read_in((const uint8_t *)"\x80\x84\xFF\xFF\xFF\xFF\x00", 7, 0, 0), URDOS_DER_FINE);
    CHECK(!urdos_der_between(&reader));
    CHECK(told.text[0] == '\0');
}

static void test_containment(void)
{
    /* A value longer than what is left of the value it is in. */
    same_story("A0 03 80 02 00 00", URDOS_DER_OVERRUN);
    same_story("A0 04 A1 03 80 01 00", URDOS_DER_OVERRUN);
    /* A value whose tag or length runs over the end of the value it is in. */
    CHECK_EQ_U(read_in((const uint8_t *)"\xA0\x01\x80\x00", 4, 0, 0), URDOS_DER_OVERRUN);
    CHECK_EQ_U(read_in((const uint8_t *)"\xA0\x02\x9F\x1F\x00", 5, 0, 0), URDOS_DER_OVERRUN);
    CHECK_EQ_U(read_in((const uint8_t *)"\xA0\x02\x80\x81\x80", 5, 0, 0), URDOS_DER_OVERRUN);
    /* The nesting the reader follows, and one more. */
    same_story("A0 0E A0 0C A0 0A A0 08 A0 06 A0 04 A0 02 A0 00", URDOS_DER_FINE);
    same_story("A0 10 A0 0E A0 0C A0 0A A0 08 A0 06 A0 04 A0 02 81 00", URDOS_DER_FINE);
    same_story("A0 10 A0 0E A0 0C A0 0A A0 08 A0 06 A0 04 A0 02 A0 00", URDOS_DER_TOO_DEEP);
    /* What is passed over may be as deep as it likes, and need not even be DER. */
    told.pass = URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 5u);
    told.pass_set = true;
    same_story("A0 12 A0 10 A0 0E A0 0C A0 0A A0 08 A0 06 A5 04 A0 02 A0 00", URDOS_DER_FINE);
    same_story("A0 08 A5 03 80 FF FF 81 01 07", URDOS_DER_FINE);
    same_story("A5 00 A0 04 A5 00 80 00", URDOS_DER_FINE);
    CHECK(strstr(told.text, "L1 A0000005") == NULL && strstr(told.text, "L2 A0000005") == NULL);
    told.pass_set = false;
}

static void test_stop(void)
{
    static const uint8_t data[] = { 0xA0, 0x07, 0x80, 0x01, 0x05, 0xA1, 0x02, 0x81, 0x00, 0x82, 0x00 };
    unsigned events;

    told.stop_at = 0;
    CHECK_EQ_U(read_in(data, sizeof(data), 0, 0), URDOS_DER_FINE);
    events = told.events;
    CHECK_EQ_U(events, 7);
    /* A stop at any event ends the reading there, and nothing is told after it. */
    for (unsigned stop = 1; stop <= events; stop++) {
        told.stop_at = stop;
        CHECK_EQ_U(read_in(data, sizeof(data), 0, 0), URDOS_DER_STOPPED);
        CHECK_EQ_U(told.events, stop);
        CHECK_EQ_U(read_in(data, sizeof(data), 1, 0), URDOS_DER_STOPPED);
        CHECK_EQ_U(told.events, stop);
    }
    told.stop_at = 0;
}

static void test_offsets(void)
{
    static const uint8_t data[] = { 0xA0, 0x03, 0x80, 0x01, 0x05, 0xA1, 0x08, 0x81, 0x00, 0xA2, 0x04, 0x9F, 0x1F, 0x01, 0x07 };

    /* Each value by where it begins in the value at depth 1; a value that ends is named by where it began. */
    CHECK_EQ_U(read_in(data, sizeof(data), 1, 0), URDOS_DER_FINE);
    CHECK(strcmp(told.text, "E1 A0000000 3 @0\nV2 80000000 1 00000005 @2\nL1 A0000000 @0\n"
                            "E1 A0000001 8 @0\nV2 80000001 0 00000000 @2\nE2 A0000002 4 @4\nV3 8000001F 1 00000007 @6\n"
                            "L2 A0000002 @4\nL1 A0000001 @0\n") == 0);
}

static void test_places(void)
{
    static const uint8_t data[] = { 0xA0, 0x03, 0x80, 0x01, 0x05, 0xA1, 0x05, 0x81, 0x03, 0x01, 0x02, 0x03 };

    /* Between two values that stand by themselves, and nowhere else. */
    urdos_der_begin(&reader);
    memset(&told, 0, sizeof(told));
    CHECK(urdos_der_between(&reader));
    for (size_t i = 0; i < sizeof(data); i++) {
        CHECK(urdos_der_feed(&reader, &data[i], 1, sink, &told));
        CHECK(urdos_der_between(&reader) == (i == 4u || i == 11u));
        /* The count of octets since the value at depth 1 began. */
        CHECK_EQ_U(reader.element_at, (i <= 4u) ? i + 1u : i - 4u);
    }
}

static void test_unsigned(void)
{
    static const struct {
        const char *octets;
        uint32_t max;
        bool fine;
        uint32_t value;
    } rows[] = {
        { "00", 255, true, 0 },           { "7F", 255, true, 127 },        { "00 80", 255, true, 128 },      { "00 FF", 255, true, 255 },
        { "01 00", 255, false, 0 },       { "01 00", 32767, true, 256 },   { "7F FF", 32767, true, 32767 },  { "00 80 00", 32767, false, 0 },
        { "00 80 00", 65535, true, 32768 }, { "00 FF FF FF FF", 0xFFFFFFFFu, true, 0xFFFFFFFFu },           { "7F FF FF FF", 0x7FFFFFFFu, true, 0x7FFFFFFFu },
        /* Negative. */
        { "80", 255, false, 0 },          { "FF", 255, false, 0 },         { "FF 7F", 65535, false, 0 },
        /* Not the fewest octets (X.690 clause 8.3.2). */
        { "00 00", 255, false, 0 },       { "00 7F", 255, false, 0 },      { "00 00 80", 255, false, 0 },
        /* More than 32 bits. */
        { "01 00 00 00 00", 0xFFFFFFFFu, false, 0 }, { "00 01 00 00 00 00", 0xFFFFFFFFu, false, 0 },
    };

    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        uint8_t octets[8];
        uint32_t value = 0xDEADBEEFu;
        size_t size = hex_bytes(rows[i].octets, octets, sizeof(octets));

        CHECK(urdos_der_unsigned(octets, (uint32_t)size, rows[i].max, &value) == rows[i].fine);
        CHECK_EQ_U(value, rows[i].fine ? rows[i].value : 0xDEADBEEFu);
    }
    {
        uint32_t value = 0xDEADBEEFu;

        /* No octet at all is no INTEGER. */
        CHECK(!urdos_der_unsigned((const uint8_t *)"", 0, 255, &value));
        CHECK_EQ_U(value, 0xDEADBEEFu);
    }
}

void test_pkg_der(void)
{
    memset(&told, 0, sizeof(told));
    test_structures();
    test_tags();
    test_lengths();
    test_containment();
    test_stop();
    test_offsets();
    test_places();
    test_unsigned();
}
