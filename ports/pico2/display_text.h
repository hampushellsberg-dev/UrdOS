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
 * UrdOS on the Pico 2: what the display shows, as text (the processing details, such as a SELECT with
 * its file identifier or a decrypted OTA packet), updated only after the processing of a command or
 * operation is done, so that it does not interfere with the card's processing. Pure code, tested on
 * the workstation: a header line and the last commands, one line each, made from a command's octets,
 * its status word and what the card kept of a secured packet. Nothing secret is shown: no command
 * data but a file identifier, an ES10 tag or a TAR, never a PIN, a key or the content of a packet.
 */
#ifndef URDOS_DISPLAY_TEXT_H
#define URDOS_DISPLAY_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* 128 by 64 pixels in cells of 6 by 8: 21 characters, 8 lines (the header and 7 of the log). */
#define URDOS_DISPLAY_COLUMNS 21u
#define URDOS_DISPLAY_LINES 8u
#define URDOS_DISPLAY_LOG (URDOS_DISPLAY_LINES - 1u)

typedef struct {
    char header[URDOS_DISPLAY_COLUMNS + 1u];
    char log[URDOS_DISPLAY_LOG][URDOS_DISPLAY_COLUMNS + 1u]; /* the oldest first */
    uint8_t count;                                           /* lines of the log in use */
    uint32_t commands;
    bool completable; /* the last line is a command whose '61 xx' a GET RESPONSE completes */
} urdos_display_text;

/* What the card kept of the last envelope's secured packet (urdos/ota.h): status 0xFF when it brought none. */
typedef struct {
    uint8_t status;
    uint8_t tar[3];
    bool ciphered;
} urdos_display_ota;

void urdos_display_text_reset(urdos_display_text *text);
/* A line of its own for an event of the link (power on, power off, a reset). */
void urdos_display_text_event(urdos_display_text *text, const char *what);
/* One command and its status word; `ota` NULL for a command that is no ENVELOPE. A GET RESPONSE completes the line before it. */
void urdos_display_text_command(urdos_display_text *text, const uint8_t *apdu, size_t len, uint16_t sw, const urdos_display_ota *ota);

#endif
