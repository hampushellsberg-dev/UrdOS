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

/* UrdOS on the Pico 2: the display's text (display_text.h). */
#include "display_text.h"

#include <stdio.h>
#include <string.h>

#include "urdos/ins.h"

/* The command's name as the instruction tables have it (urdos/ins.h, the one home of them), '_' read as ' '. */
typedef struct {
    const char *name;
    uint8_t ins;
    uint8_t ins_class;
} named_row;

static const named_row g_names[] = {
#define URDOS_DISPLAY_ROW(name, ins, klass) { #name, ins, klass },
    URDOS_INS_TABLE(URDOS_DISPLAY_ROW)
    URDOS_INS_TABLE_TS102222(URDOS_DISPLAY_ROW)
    URDOS_INS_TABLE_GP(URDOS_DISPLAY_ROW)
#undef URDOS_DISPLAY_ROW
};

/*
 * The row of an instruction under a class: a CLA with b8 clear is the interindustry column, '80' and '8X', 'CX', 'EX'
 * the proprietary ones (TS 102 221 v18.4 clause 10.1.1, Table 10.3; urdos/ins.h). NULL for one no table names.
 */
static const char *name_of(uint8_t cla, uint8_t ins)
{
    bool interindustry = (cla & 0x80u) == 0u;
    size_t i;

    for (i = 0u; i < sizeof(g_names) / sizeof(g_names[0]); i++) {
        if (g_names[i].ins != ins) {
            continue;
        }
        if (interindustry == (g_names[i].ins_class == URDOS_INS_CLASS_INTERINDUSTRY)) {
            return g_names[i].name;
        }
    }
    return NULL;
}

static void put_line(char *out, const char *left, uint16_t sw)
{
    /* The status word at the end, the left part cut to the room before it: 16 characters, a space, 4. */
    char line[URDOS_DISPLAY_COLUMNS + 1u];
    size_t n = strlen(left);

    memset(line, ' ', URDOS_DISPLAY_COLUMNS);
    line[URDOS_DISPLAY_COLUMNS] = '\0';
    if (n > URDOS_DISPLAY_COLUMNS - 5u) {
        n = URDOS_DISPLAY_COLUMNS - 5u;
    }
    memcpy(line, left, n);
    for (size_t i = 0u; i < n; i++) {
        if (line[i] == '_') {
            line[i] = ' ';
        }
    }
    (void)snprintf(&line[URDOS_DISPLAY_COLUMNS - 4u], 5u, "%04X", (unsigned)sw);
    memcpy(out, line, sizeof(line));
}

static void push(urdos_display_text *text, const char *left, uint16_t sw)
{
    if (text->count == URDOS_DISPLAY_LOG) {
        memmove(text->log[0], text->log[1], (URDOS_DISPLAY_LOG - 1u) * sizeof(text->log[0]));
        text->count--;
    }
    put_line(text->log[text->count], left, sw);
    text->count++;
}

static void header(urdos_display_text *text)
{
    char line[URDOS_DISPLAY_COLUMNS + 8u];

    (void)snprintf(line, sizeof(line), "UrdOS    cmds %7lu", (unsigned long)text->commands);
    memcpy(text->header, line, URDOS_DISPLAY_COLUMNS);
    text->header[URDOS_DISPLAY_COLUMNS] = '\0';
}

void urdos_display_text_reset(urdos_display_text *text)
{
    memset(text, 0, sizeof(*text));
    header(text);
}

void urdos_display_text_event(urdos_display_text *text, const char *what)
{
    char line[URDOS_DISPLAY_COLUMNS + 1u];

    if (text->count == URDOS_DISPLAY_LOG) {
        memmove(text->log[0], text->log[1], (URDOS_DISPLAY_LOG - 1u) * sizeof(text->log[0]));
        text->count--;
    }
    memset(line, ' ', URDOS_DISPLAY_COLUMNS);
    line[URDOS_DISPLAY_COLUMNS] = '\0';
    for (size_t i = 0u; i < URDOS_DISPLAY_COLUMNS && what[i] != '\0'; i++) {
        line[i] = what[i];
    }
    memcpy(text->log[text->count], line, sizeof(line));
    text->count++;
    text->completable = false;
}

void urdos_display_text_command(urdos_display_text *text, const uint8_t *apdu, size_t len, uint16_t sw, const urdos_display_ota *ota)
{
    char left[48];
    const char *name;
    const uint8_t *data = (len > 5u) ? &apdu[5] : NULL;
    size_t lc = (len > 5u) ? apdu[4] : 0u;

    if (len < 4u) {
        return;
    }
    if (len > 5u && lc > len - 5u) {
        lc = len - 5u;
    }
    text->commands++;
    header(text);
    /* GET RESPONSE: the status word of the command it fetches for (TS 102 221 v18.4 clause 12.1.1), on that line. */
    if (apdu[1] == 0xC0u && text->completable && text->count > 0u) {
        (void)snprintf(&text->log[text->count - 1u][URDOS_DISPLAY_COLUMNS - 4u], 5u, "%04X", (unsigned)sw);
        text->completable = (sw >> 8) == 0x61u;
        return;
    }
    name = name_of(apdu[0], apdu[1]);
    if (name == NULL) {
        (void)snprintf(left, sizeof(left), "INS %02X", (unsigned)apdu[1]);
    } else if (apdu[1] == 0xA4u && data != NULL && lc >= 2u) {
        /* SELECT: by file identifier or by path the last identifier; by DF name the last two octets of the AID. */
        bool by_name = apdu[2] == 0x04u;
        (void)snprintf(left, sizeof(left), "SELECT %s%02X%02X", by_name ? "AID.." : "", (unsigned)data[lc - 2u], (unsigned)data[lc - 1u]);
    } else if (apdu[1] == 0xE2u && data != NULL && lc >= 2u && data[0] == 0xBFu) {
        /* STORE DATA to the ISD-R: the ES10 function by its tag (SGP.22 v2.7 clause 5.7.2). */
        (void)snprintf(left, sizeof(left), "ES10 BF%02X", (unsigned)data[1]);
    } else if (apdu[1] == 0xC2u && data != NULL && lc >= 1u && data[0] == 0xD1u && ota != NULL && ota->status != 0xFFu) {
        /*
         * A secured packet the card opened from an SMS-PP download ('D1', TS 102 223 v18.3 clause 9.1; the card sets
         * the status afresh for each of those alone): its TAR, deciphered or plain, the status of its response
         * (TS 102 225 v19).
         */
        (void)snprintf(left, sizeof(left), "OTA %02X%02X%02X %c:%02X", (unsigned)ota->tar[0], (unsigned)ota->tar[1], (unsigned)ota->tar[2],
                       ota->ciphered ? 'D' : 'P', (unsigned)ota->status);
    } else if (apdu[1] == 0xC2u && data != NULL && lc >= 1u) {
        /* Another envelope: its tag (TS 102 223 v18.3 clause 9.1), never its data. */
        (void)snprintf(left, sizeof(left), "ENVELOPE %02X", (unsigned)data[0]);
    } else if (apdu[1] >= 0x20u && apdu[1] <= 0x2Cu && (apdu[1] & 0x01u) == 0u) {
        /* The PIN commands: the key reference alone, never a value. */
        (void)snprintf(left, sizeof(left), "%s %02X", name, (unsigned)apdu[3]);
    } else {
        (void)snprintf(left, sizeof(left), "%s", name);
    }
    push(text, left, sw);
    text->completable = (sw >> 8) == 0x61u;
}
