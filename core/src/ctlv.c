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

/* UrdOS: COMPREHENSION-TLV data objects. TS 101 220 v19 clause 7.1 (Tables 7.2 to 7.6). */
#include <string.h>

#include "urdos/ctlv.h"

urdos_ctlv_status urdos_ctlv_next(const uint8_t *data, uint16_t len, uint16_t *at, urdos_ctlv *out)
{
    uint16_t pos = *at;
    uint8_t first;
    uint16_t value_len;
    uint8_t length_bytes;

    if (pos >= len) {
        return URDOS_CTLV_END;
    }
    /* A tag and a length need two bytes at least. */
    if ((uint16_t)(len - pos) < 2u) {
        return URDOS_CTLV_SHORT;
    }
    memset(out, 0, sizeof(*out));
    first = data[pos];
    /* Table 7.2: '00' and 'FF' are not used, '80' is reserved for future use. */
    if (first == 0x00u || first == 0x80u || first == 0xFFu) {
        return URDOS_CTLV_BAD_TAG;
    }
    if (first == 0x7Fu) {
        /* Table 7.5: '7F', then CR in b8 of the next byte and a value of 15 bits, '00 01' to '7F FF'. */
        uint16_t value;

        if ((uint16_t)(len - pos) < 4u) {
            return URDOS_CTLV_SHORT;
        }
        value = (uint16_t)(((data[pos + 1u] & 0x7Fu) << 8) | data[pos + 2u]);
        if (value == 0u) {
            return URDOS_CTLV_BAD_TAG;
        }
        /*
         * Clause 7.1.1.0: "The same value in the different formats represents the same data object" (row
         * A123's reading (a)): a value of '00 01' to '00 7E' is the object of that single byte value, its flag
         * from b8 of byte 2, so that every reader takes it as such; '00 7F' and above stay three-byte tags.
         */
        out->three_byte = value > 0x7Eu;
        out->cr = (data[pos + 1u] & 0x80u) != 0u;
        out->tag = value;
        pos = (uint16_t)(pos + 3u);
    } else {
        /* Table 7.4: CR in b8, the tag value in b1 to b7. */
        out->cr = (first & 0x80u) != 0u;
        out->tag = (uint16_t)(first & 0x7Fu);
        pos = (uint16_t)(pos + 1u);
    }
    /* Table 7.6. */
    if (data[pos] < 0x80u) {
        value_len = data[pos];
        length_bytes = 1u;
    } else if (data[pos] == 0x81u) {
        if ((uint16_t)(len - pos) < 2u) {
            return URDOS_CTLV_SHORT;
        }
        value_len = data[pos + 1u];
        length_bytes = 2u;
        if (value_len < 0x80u) {
            return URDOS_CTLV_BAD_LENGTH;
        }
    } else if (data[pos] == 0x82u) {
        if ((uint16_t)(len - pos) < 3u) {
            return URDOS_CTLV_SHORT;
        }
        value_len = (uint16_t)((data[pos + 1u] << 8) | data[pos + 2u]);
        length_bytes = 3u;
        if (value_len < 0x0100u) {
            return URDOS_CTLV_BAD_LENGTH;
        }
    } else if (data[pos] == 0x83u) {
        /* '01 00 00' and more: no object of that size fits in the data the card is ever given. */
        if ((uint16_t)(len - pos) < 4u) {
            return URDOS_CTLV_SHORT;
        }
        if (data[pos + 1u] == 0u) {
            return URDOS_CTLV_BAD_LENGTH;
        }
        return URDOS_CTLV_OVERRUN;
    } else {
        return URDOS_CTLV_BAD_LENGTH;
    }
    pos = (uint16_t)(pos + length_bytes);
    if (value_len > (uint16_t)(len - pos)) {
        return URDOS_CTLV_OVERRUN;
    }
    out->value = &data[pos];
    out->len = value_len;
    *at = (uint16_t)(pos + value_len);
    return URDOS_CTLV_OK;
}

bool urdos_ctlv_put(uint8_t *out, uint16_t cap, uint16_t *at, uint8_t tag_byte, const uint8_t *value, uint16_t len)
{
    uint16_t header = (len < 0x80u) ? 2u : 3u;
    uint16_t pos = *at;

    if (tag_byte == 0x00u || tag_byte == 0x80u || tag_byte == 0xFFu || tag_byte == 0x7Fu || len > 0xFFu) {
        return false;
    }
    if (pos > cap || cap - pos < header + len) {
        return false;
    }
    out[pos++] = tag_byte;
    if (header == 3u) {
        out[pos++] = 0x81u;
    }
    out[pos++] = (uint8_t)len;
    if (len > 0u) {
        memmove(&out[pos], value, len);
    }
    *at = (uint16_t)(pos + len);
    return true;
}
