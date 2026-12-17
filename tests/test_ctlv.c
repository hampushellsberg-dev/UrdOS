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

/* UrdOS tests: COMPREHENSION-TLV, TS 101 220 v19 clause 7.1 (Tables 7.2 to 7.6). */
#include <string.h>

#include "check.h"
#include "urdos/ctlv.h"
#include "support.h"

static urdos_ctlv_status next_of(const char *hex, uint16_t start, uint16_t *at, urdos_ctlv *obj)
{
    static uint8_t data[300];
    size_t len = hex_bytes(hex, data, sizeof(data));

    *at = start;
    return urdos_ctlv_next(data, (uint16_t)len, at, obj);
}

/* Rule 6: nothing, one byte, a cut header, a length that claims too much. */
static void test_edges(void)
{
    urdos_ctlv obj;
    uint16_t at;

    CHECK_EQ_U(next_of("", 0, &at, &obj), URDOS_CTLV_END);
    CHECK_EQ_U(next_of("81", 0, &at, &obj), URDOS_CTLV_SHORT);
    CHECK_EQ_U(at, 0);
    /* A cut length of each form, and a cut three-byte tag. */
    CHECK_EQ_U(next_of("01 81", 0, &at, &obj), URDOS_CTLV_SHORT);
    CHECK_EQ_U(next_of("01 82 01", 0, &at, &obj), URDOS_CTLV_SHORT);
    CHECK_EQ_U(next_of("01 83 01 00", 0, &at, &obj), URDOS_CTLV_SHORT);
    CHECK_EQ_U(next_of("7F 80 01", 0, &at, &obj), URDOS_CTLV_SHORT);
    /* A value that runs past the end, in each length form (clause 6.10.6 of TS 102 223 v18.3). */
    CHECK_EQ_U(next_of("81 05 01 02 03", 0, &at, &obj), URDOS_CTLV_OVERRUN);
    CHECK_EQ_U(at, 0);
    CHECK_EQ_U(next_of("81 81 80 01 02", 0, &at, &obj), URDOS_CTLV_OVERRUN);
    CHECK_EQ_U(next_of("81 82 01 00 01 02", 0, &at, &obj), URDOS_CTLV_OVERRUN);
    CHECK_EQ_U(next_of("81 83 01 00 00 01", 0, &at, &obj), URDOS_CTLV_OVERRUN);
    CHECK_EQ_U(next_of("7F 80 01 03 AA", 0, &at, &obj), URDOS_CTLV_OVERRUN);
    /* The end of the data is not an object, wherever it is reached. */
    CHECK_EQ_U(next_of("01 00", 2, &at, &obj), URDOS_CTLV_END);
}

/* Table 7.2: the first byte decides the format; '00', '80' and 'FF' are none. */
static void test_tags(void)
{
    urdos_ctlv obj;
    uint16_t at;

    CHECK_EQ_U(next_of("01 00", 0, &at, &obj), URDOS_CTLV_OK);
    CHECK_EQ_U(obj.tag, 0x01);
    CHECK(!obj.cr && !obj.three_byte);
    CHECK_EQ_U(obj.len, 0);
    CHECK_EQ_U(at, 2);
    CHECK_EQ_U(next_of("81 03 01 02 03", 0, &at, &obj), URDOS_CTLV_OK);
    CHECK_EQ_U(obj.tag, 0x01);
    CHECK(obj.cr);
    CHECK_EQ_U(obj.len, 3);
    CHECK_EQ_U(obj.value[2], 0x03);
    CHECK_EQ_U(at, 5);
    CHECK_EQ_U(next_of("7E 01 AA", 0, &at, &obj), URDOS_CTLV_OK);
    CHECK_EQ_U(obj.tag, 0x7E);
    CHECK_EQ_U(next_of("FE 01 AA", 0, &at, &obj), URDOS_CTLV_OK);
    CHECK_EQ_U(obj.tag, 0x7E);
    CHECK(obj.cr);
    CHECK_EQ_U(next_of("00 00", 0, &at, &obj), URDOS_CTLV_BAD_TAG);
    CHECK_EQ_U(next_of("80 00", 0, &at, &obj), URDOS_CTLV_BAD_TAG);
    CHECK_EQ_U(next_of("FF 00", 0, &at, &obj), URDOS_CTLV_BAD_TAG);
    /* Table 7.5: '7F', then CR in b8 and 15 bits of value, '00 01' to '7F FF'. */
    CHECK_EQ_U(next_of("7F 80 7F 02 AA BB", 0, &at, &obj), URDOS_CTLV_OK);
    CHECK(obj.three_byte && obj.cr);
    CHECK_EQ_U(obj.tag, 0x007F);
    CHECK_EQ_U(obj.len, 2);
    CHECK_EQ_U(at, 6);
    CHECK_EQ_U(next_of("7F 7F FF 00", 0, &at, &obj), URDOS_CTLV_OK);
    CHECK(obj.three_byte && !obj.cr);
    CHECK_EQ_U(obj.tag, 0x7FFF);
    CHECK_EQ_U(next_of("7F 01 00 00", 0, &at, &obj), URDOS_CTLV_OK);
    CHECK(obj.three_byte && obj.tag == 0x0100);
    /*
     * Clause 7.1.1.0, "The same value in the different formats represents the same data object" (row A123):
     * '7F 00 01' to '7F 00 7E' are the single byte objects '01' to '7E', the flag from b8 of the second byte.
     */
    CHECK_EQ_U(next_of("7F 80 01 02 AA BB", 0, &at, &obj), URDOS_CTLV_OK);
    CHECK(!obj.three_byte && obj.cr);
    CHECK_EQ_U(obj.tag, 0x01);
    CHECK_EQ_U(obj.len, 2);
    CHECK_EQ_U(obj.value[1], 0xBB);
    CHECK_EQ_U(at, 6);
    CHECK_EQ_U(next_of("7F 00 01 00", 0, &at, &obj), URDOS_CTLV_OK);
    CHECK(!obj.three_byte && !obj.cr && obj.tag == 0x01);
    CHECK_EQ_U(next_of("7F 00 7E 01 AA", 0, &at, &obj), URDOS_CTLV_OK);
    CHECK(!obj.three_byte && !obj.cr && obj.tag == 0x7E);
    CHECK_EQ_U(next_of("7F 80 7E 00", 0, &at, &obj), URDOS_CTLV_OK);
    CHECK(!obj.three_byte && obj.cr && obj.tag == 0x7E);
    CHECK_EQ_U(next_of("7F 00 00 00", 0, &at, &obj), URDOS_CTLV_BAD_TAG);
    CHECK_EQ_U(next_of("7F 80 00 00", 0, &at, &obj), URDOS_CTLV_BAD_TAG);
}

/* Table 7.6: four forms, each with its own range. */
static void test_lengths(void)
{
    char hex[700];
    urdos_ctlv obj;
    uint16_t at;
    unsigned i;

    strcpy(hex, "01 81 80");
    for (i = 0; i < 128; i++) {
        strcat(hex, " AB");
    }
    CHECK_EQ_U(next_of(hex, 0, &at, &obj), URDOS_CTLV_OK);
    CHECK_EQ_U(obj.len, 128);
    CHECK_EQ_U(at, 131);
    /* A value that the one-byte form codes, given in the two-byte form: outside the range of that form. */
    CHECK_EQ_U(next_of("01 81 05 01 02 03 04 05", 0, &at, &obj), URDOS_CTLV_BAD_LENGTH);
    CHECK_EQ_U(next_of("01 81 7F 01", 0, &at, &obj), URDOS_CTLV_BAD_LENGTH);
    CHECK_EQ_U(next_of("01 82 00 FF 01", 0, &at, &obj), URDOS_CTLV_BAD_LENGTH);
    CHECK_EQ_U(next_of("01 83 00 FF FF 01", 0, &at, &obj), URDOS_CTLV_BAD_LENGTH);
    /* Length bytes the table does not have. */
    CHECK_EQ_U(next_of("01 80 00", 0, &at, &obj), URDOS_CTLV_BAD_LENGTH);
    CHECK_EQ_U(next_of("01 84 00 00 00 01 00", 0, &at, &obj), URDOS_CTLV_BAD_LENGTH);
    CHECK_EQ_U(next_of("01 FF 00", 0, &at, &obj), URDOS_CTLV_BAD_LENGTH);
    /* Objects one after another, each at its place. */
    CHECK_EQ_U(next_of("81 03 01 26 00 82 02 82 81 83 01 00", 0, &at, &obj), URDOS_CTLV_OK);
    CHECK_EQ_U(at, 5);
    CHECK_EQ_U(next_of("81 03 01 26 00 82 02 82 81 83 01 00", 5, &at, &obj), URDOS_CTLV_OK);
    CHECK_EQ_U(obj.tag, 0x02);
    CHECK_EQ_U(at, 9);
    CHECK_EQ_U(next_of("81 03 01 26 00 82 02 82 81 83 01 00", 9, &at, &obj), URDOS_CTLV_OK);
    CHECK_EQ_U(obj.tag, 0x03);
    CHECK_EQ_U(at, 12);
}

static void test_put(void)
{
    uint8_t buf[300];
    uint8_t value[200];
    urdos_ctlv obj;
    uint16_t at = 0;
    uint16_t read_at = 0;

    memset(value, 0x5A, sizeof(value));
    CHECK(urdos_ctlv_put(buf, sizeof(buf), &at, 0x81, (const uint8_t *)"\x01\x26\x00", 3));
    CHECK_EQ_U(at, 5);
    CHECK(memcmp(buf, "\x81\x03\x01\x26\x00", 5) == 0);
    /* 128 bytes and more take the two-byte length. */
    CHECK(urdos_ctlv_put(buf, sizeof(buf), &at, 0x36, value, 200));
    CHECK_EQ_U(at, 5 + 3 + 200);
    CHECK_EQ_U(buf[5], 0x36);
    CHECK_EQ_U(buf[6], 0x81);
    CHECK_EQ_U(buf[7], 200);
    CHECK(urdos_ctlv_put(buf, sizeof(buf), &at, 0x03, NULL, 0));
    CHECK_EQ_U(at, 210);
    /* What was written reads back. */
    CHECK_EQ_U(urdos_ctlv_next(buf, at, &read_at, &obj), URDOS_CTLV_OK);
    CHECK(obj.cr && obj.tag == 1 && obj.len == 3);
    CHECK_EQ_U(urdos_ctlv_next(buf, at, &read_at, &obj), URDOS_CTLV_OK);
    CHECK(!obj.cr && obj.tag == 0x36 && obj.len == 200 && obj.value[199] == 0x5A);
    CHECK_EQ_U(urdos_ctlv_next(buf, at, &read_at, &obj), URDOS_CTLV_OK);
    CHECK(obj.tag == 3 && obj.len == 0);
    CHECK_EQ_U(urdos_ctlv_next(buf, at, &read_at, &obj), URDOS_CTLV_END);
    /* Refused, and nothing written: no room, no one-byte tag, a value too long for a short command. */
    at = 0;
    CHECK(!urdos_ctlv_put(buf, 4, &at, 0x81, (const uint8_t *)"\x01\x26\x00", 3));
    CHECK(!urdos_ctlv_put(buf, 129, &at, 0x36, value, 128));
    CHECK(!urdos_ctlv_put(buf, sizeof(buf), &at, 0x7F, value, 1));
    CHECK(!urdos_ctlv_put(buf, sizeof(buf), &at, 0x00, value, 1));
    CHECK(!urdos_ctlv_put(buf, sizeof(buf), &at, 0x80, value, 1));
    CHECK(!urdos_ctlv_put(buf, sizeof(buf), &at, 0xFF, value, 1));
    CHECK(!urdos_ctlv_put(buf, sizeof(buf), &at, 0x36, value, 256));
    CHECK_EQ_U(at, 0);
    at = 10;
    CHECK(!urdos_ctlv_put(buf, 5, &at, 0x01, value, 0));
    CHECK_EQ_U(at, 10);
}

void test_ctlv(void)
{
    test_edges();
    test_tags();
    test_lengths();
    test_put();
}
