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

/* UrdOS tests: the text of the Pico 2's display (ports/pico2/display_text.h), on the workstation. */
#include <string.h>

#include "check.h"
#include "display_text.h"

static bool line_is(const urdos_display_text *text, unsigned i, const char *want)
{
    char padded[URDOS_DISPLAY_COLUMNS + 1u];

    memset(padded, ' ', URDOS_DISPLAY_COLUMNS);
    padded[URDOS_DISPLAY_COLUMNS] = '\0';
    memcpy(padded, want, strlen(want) - 4u);
    memcpy(&padded[URDOS_DISPLAY_COLUMNS - 4u], &want[strlen(want) - 4u], 4u);
    return i < text->count && strcmp(text->log[i], padded) == 0;
}

void test_display_text(void)
{
    urdos_display_text text;
    static const uint8_t select_mf[] = { 0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00 };
    static const uint8_t get_response[] = { 0x00, 0xC0, 0x00, 0x00, 0x28 };
    static const uint8_t select_isdr[] = { 0x00, 0xA4, 0x04, 0x00, 0x10, 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF,
                                           0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x01, 0x00 };
    static const uint8_t es10[] = { 0x80, 0xE2, 0x91, 0x00, 0x03, 0xBF, 0x2D, 0x00 };
    static const uint8_t verify[] = { 0x00, 0x20, 0x00, 0x01, 0x08, '1', '2', '3', '4', 0xFF, 0xFF, 0xFF, 0xFF };
    static const uint8_t envelope[] = { 0x80, 0xC2, 0x00, 0x00, 0x03, 0xD1, 0x01, 0x00 };
    static const uint8_t unknown[] = { 0x00, 0x99, 0x00, 0x00 };
    urdos_display_ota ota = { 0x00u, { 0xB0u, 0x01u, 0x20u }, true };
    urdos_display_ota none = { 0xFFu, { 0u, 0u, 0u }, false };
    unsigned i;

    urdos_display_text_reset(&text);
    CHECK_EQ_U(text.count, 0u);
    CHECK(strcmp(text.header, "UrdOS    cmds       0") == 0);
    urdos_display_text_event(&text, "POWER ON");
    urdos_display_text_command(&text, select_mf, sizeof(select_mf), 0x6128u, NULL);
    CHECK(line_is(&text, 1u, "SELECT 3F006128"));
    /* A GET RESPONSE completes the line of the command it fetches for, and takes no line of its own. */
    urdos_display_text_command(&text, get_response, sizeof(get_response), 0x9000u, NULL);
    CHECK_EQ_U(text.count, 2u);
    CHECK(line_is(&text, 1u, "SELECT 3F009000"));
    urdos_display_text_command(&text, select_isdr, sizeof(select_isdr), 0x9000u, NULL);
    CHECK(line_is(&text, 2u, "SELECT AID..01009000"));
    urdos_display_text_command(&text, es10, sizeof(es10), 0x6100u, NULL);
    CHECK(line_is(&text, 3u, "ES10 BF2D6100"));
    /* The PIN's value is never shown: the key reference alone. */
    urdos_display_text_command(&text, verify, sizeof(verify), 0x9000u, NULL);
    CHECK(line_is(&text, 4u, "VERIFY PIN 019000"));
    CHECK(strstr(text.log[4], "1234") == NULL && strstr(text.log[4], "3132") == NULL);
    /* An envelope with a secured packet the card opened, deciphered; one with none shows its tag. */
    urdos_display_text_command(&text, envelope, sizeof(envelope), 0x9000u, &ota);
    CHECK(line_is(&text, 5u, "OTA B00120 D:009000"));
    urdos_display_text_command(&text, envelope, sizeof(envelope), 0x9000u, &none);
    CHECK(line_is(&text, 6u, "ENVELOPE D19000"));
    /* An envelope of another kind never shows a packet's status left from an earlier SMS-PP download. */
    {
        static const uint8_t event[] = { 0x80, 0xC2, 0x00, 0x00, 0x03, 0xD6, 0x01, 0x00 };
        urdos_display_text_command(&text, event, sizeof(event), 0x9000u, &ota);
        CHECK(line_is(&text, 6u, "ENVELOPE D69000"));
    }
    /* The log keeps the last seven: the oldest goes. */
    urdos_display_text_command(&text, unknown, sizeof(unknown), 0x6D00u, NULL);
    CHECK_EQ_U(text.count, URDOS_DISPLAY_LOG);
    CHECK(line_is(&text, 0u, "SELECT AID..01009000"));
    CHECK(line_is(&text, 6u, "INS 996D00"));
    CHECK(strcmp(text.header, "UrdOS    cmds       9") == 0);
    /* Every line is exactly the width of the display. */
    for (i = 0u; i < text.count; i++) {
        CHECK_EQ_U(strlen(text.log[i]), URDOS_DISPLAY_COLUMNS);
    }
    /* Too short to be a command: nothing. A length byte above the octets given is cut to them. */
    urdos_display_text_command(&text, unknown, 3u, 0x9000u, NULL);
    CHECK_EQ_U(text.commands, 9u);
    {
        static const uint8_t lying[] = { 0x00, 0xA4, 0x00, 0x04, 0xFF, 0x3F };
        urdos_display_text_command(&text, lying, sizeof(lying), 0x6A82u, NULL);
        CHECK(text.count == URDOS_DISPLAY_LOG && strlen(text.log[URDOS_DISPLAY_LOG - 1u]) == URDOS_DISPLAY_COLUMNS);
    }
}
