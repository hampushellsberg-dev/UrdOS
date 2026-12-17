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

/* UrdOS tests: profile packages written as text (pkg_text.h). */
#include "pkg_text.h"

#include <ctype.h>
#include <stdbool.h>
#include <string.h>

#define DEPTH_MAX 12u
#define INNER_MAX 16384u

static void spaces(const char **text)
{
    while (**text == ' ' || **text == '\n') {
        (*text)++;
    }
}

static unsigned hex_digit(char c)
{
    return (c >= '0' && c <= '9') ? (unsigned)(c - '0') : (unsigned)(toupper((unsigned char)c) - 'A' + 10);
}

/* What stands before the closing brace, or the end of the text; false for a text that does not read or does not fit. */
static bool build(const char **text, uint8_t *into, size_t cap, size_t *len, unsigned depth)
{
    static uint8_t inner[DEPTH_MAX][INNER_MAX];

    *len = 0;
    for (;;) {
        uint8_t token[4];
        size_t token_len = 0;

        spaces(text);
        if (**text == '\0' || **text == '}') {
            return true;
        }
        while (isxdigit((unsigned char)(*text)[0]) && isxdigit((unsigned char)(*text)[1]) && token_len < sizeof(token)) {
            token[token_len++] = (uint8_t)((hex_digit((*text)[0]) << 4) | hex_digit((*text)[1]));
            *text += 2;
        }
        if (token_len == 0u || token_len > cap - *len) {
            return false;
        }
        memcpy(&into[*len], token, token_len);
        *len += token_len;
        if (**text == '{') {
            size_t size;
            size_t header;

            if (depth == DEPTH_MAX) {
                return false;
            }
            (*text)++;
            if (!build(text, inner[depth], INNER_MAX, &size, depth + 1u) || **text != '}') {
                return false;
            }
            (*text)++;
            header = (size < 0x80u) ? 1u : ((size < 0x100u) ? 2u : 3u);
            if (header + size > cap - *len) {
                return false;
            }
            if (size < 0x80u) {
                into[(*len)++] = (uint8_t)size;
            } else if (size < 0x100u) {
                into[(*len)++] = 0x81u;
                into[(*len)++] = (uint8_t)size;
            } else {
                into[(*len)++] = 0x82u;
                into[(*len)++] = (uint8_t)(size >> 8);
                into[(*len)++] = (uint8_t)size;
            }
            memcpy(&into[*len], inner[depth], size);
            *len += size;
        }
    }
}

size_t pkg_text(const char *text, uint8_t *into, size_t cap)
{
    size_t len = 0;

    if (!build(&text, into, cap, &len, 0u) || *text != '\0') {
        return 0;
    }
    return len;
}
