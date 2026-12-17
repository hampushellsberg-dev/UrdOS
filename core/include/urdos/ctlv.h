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
 * UrdOS: COMPREHENSION-TLV data objects, TS 101 220 v19 clause 7.1.
 *
 * The data objects of the card application toolkit: a tag of one byte ('01' to '7E' and '81' to
 * 'FE', the comprehension required flag in b8) or of three ('7F' and two bytes, the flag in b8 of
 * the second, a value of 15 bits from '00 01' to '7F FF'), and a length of one to four bytes
 * (Table 7.6). One reader and one writer; every other place goes through them.
 */
#ifndef URDOS_CTLV_H
#define URDOS_CTLV_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    /* Bits 1 to 7 of a one-byte tag ('01' to '7E'), or the 15 bits of a three-byte tag. */
    uint16_t tag;
    /*
     * A tag of the three-byte format whose value is above '00 7E'. One of '7F 00 01' to '7F 00 7E' (with either
     * flag) is read as the single byte tag of that value, three_byte false (TS 101 220 v19 clause 7.1.1.0).
     */
    bool three_byte;
    /* Comprehension required (Table 7.3). */
    bool cr;
    const uint8_t *value;
    uint16_t len;
} urdos_ctlv;

typedef enum {
    URDOS_CTLV_OK = 0,
    /* Nothing left. */
    URDOS_CTLV_END,
    /*
     * What is left is not a whole tag and length. TS 102 223 v18.3 clause 6.10.2 has the receiver
     * ignore it; the reader stops there.
     */
    URDOS_CTLV_SHORT,
    /* A first byte Table 7.2 does not use or reserves ('00', '80', 'FF'), or a three-byte tag of value '00 00'. */
    URDOS_CTLV_BAD_TAG,
    /* A length byte Table 7.6 does not have, or a value outside the range of its form ('81 05'). */
    URDOS_CTLV_BAD_LENGTH,
    /* The value runs past the end of the data: TS 102 223 v18.3 clause 6.10.6, a length error. */
    URDOS_CTLV_OVERRUN
} urdos_ctlv_status;

/*
 * The object at *at in data[0..len). On URDOS_CTLV_OK, *out is the object and *at is past it; on any
 * other status *at is left where it was.
 */
urdos_ctlv_status urdos_ctlv_next(const uint8_t *data, uint16_t len, uint16_t *at, urdos_ctlv *out);

/*
 * Appends an object of a one-byte tag (with its flag in b8, as it goes on the wire) to out[0..cap)
 * at *at. A value of up to 255 bytes: a length of one byte, or '81' and one byte. Returns false,
 * with nothing written, when it does not fit or the tag is not a one-byte tag of Table 7.2.
 */
bool urdos_ctlv_put(uint8_t *out, uint16_t cap, uint16_t *at, uint8_t tag_byte, const uint8_t *value, uint16_t len);

#endif
