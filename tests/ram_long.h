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
 * UrdOS tests: a response string of the RAM and RFM engine read again on its own, for the long scripts of
 * tests/test_scp81.c (over HTTP, GP Amendment B v1.2 clause 3.4.1) and tests/test_scp82.c (over CoAP, GP Amendment M
 * v1.0 clause 3.4), from ETSI TS 102 226 v19 Tables 5.10, 5.10a and 5.11 (page 16) and clause 5.2.1.1 (page 13): "In
 * case the data is truncated in the response of a C-APDU, the status words for this C-APDU shall be set to '62 F1' ...
 * This shall terminate the processing of the command list". No code of the card's engine (core/src/rfm.c) is used.
 */
#ifndef URDOS_TESTS_RAM_LONG_H
#define URDOS_TESTS_RAM_LONG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    bool reads;         /* the whole string reads as Table 5.10 or 5.10a, nothing after it */
    unsigned executed;  /* Table 5.11's number (definite form); the R-APDUs counted (indefinite form) */
    unsigned r_apdus;
    unsigned ok;        /* R-APDUs with '90 00' */
    uint16_t last_sw;
    size_t last_data;   /* the data octets of the last R-APDU */
} ram_long;

/* A BER-TLV length of TS 101 220 at in[*at]; false when it does not read. */
static inline bool ram_long_length(const uint8_t *in, size_t len, size_t *at, size_t *value)
{
    if (*at >= len) {
        return false;
    }
    if (in[*at] < 0x80u) {
        *value = in[(*at)++];
        return true;
    }
    if (in[*at] == 0x81u && len - *at >= 2u) {
        *value = in[*at + 1u];
        *at += 2u;
        return true;
    }
    if (in[*at] == 0x82u && len - *at >= 3u) {
        *value = ((size_t)in[*at + 1u] << 8) | in[*at + 2u];
        *at += 3u;
        return true;
    }
    return false;
}

static inline ram_long ram_long_read(const uint8_t *in, size_t len)
{
    ram_long r = { false, 0u, 0u, 0u, 0u, 0u };
    size_t at = 2u;
    size_t end = len;
    size_t v;

    if (in == NULL || len < 2u) {
        return r;
    }
    if (in[0] == 0xABu) {
        /* Table 5.10: 'AB' L, then Table 5.11's '80' Y number, then the R-APDUs. */
        at = 1u;
        if (!ram_long_length(in, len, &at, &v) || at + v != len || at + 2u > len || in[at] != 0x80u || in[at + 1u] == 0u ||
            in[at + 1u] > 3u || at + 2u + in[at + 1u] > len) {
            return r;
        }
        for (v = 0u; v < in[at + 1u]; v++) {
            r.executed = (r.executed << 8) | in[at + 2u + v];
        }
        at += 2u + in[at + 1u];
    } else if (in[0] == 0xAFu && in[1] == 0x80u && len >= 4u && in[len - 2u] == 0u && in[len - 1u] == 0u) {
        /* Table 5.10a: 'AF' '80', the R-APDUs, '00 00'. */
        end = len - 2u;
    } else {
        return r;
    }
    while (at < end) {
        size_t value;

        if (in[at] != 0x23u) {
            return r;
        }
        at++;
        if (!ram_long_length(in, end, &at, &value) || value < 2u || value > end - at) {
            return r;
        }
        r.r_apdus++;
        r.last_sw = (uint16_t)((in[at + value - 2u] << 8) | in[at + value - 1u]);
        r.last_data = value - 2u;
        r.ok += (r.last_sw == 0x9000u) ? 1u : 0u;
        at += value;
    }
    if (in[0] == 0xAFu) {
        r.executed = r.r_apdus;
    }
    r.reads = at == end;
    return r;
}

#endif
