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

/* UrdOS on the Pico 2: the SSD1306 display (oled.h). The datasheet: SSD1306 Rev 1.1 (Solomon Systech, 2008) with its
 * application note Rev 0.4 (2009) appended. */
#include "oled.h"

#include <string.h>

#include "hardware/gpio.h"
#include "hardware/i2c.h"

#define OLED_I2C i2c1
#define OLED_SDA 6u
#define OLED_SCL 7u
#define OLED_BAUD 400000u
/* A page is 129 octets on the bus at 400 kHz, some 3 ms: 20 ms is a display that does not answer. */
#define OLED_TIMEOUT_US 20000u
/* The control byte (clause 8.1.5.2): Co 0 and D/C# 0, a run of commands; Co 0 and D/C# 1, a run of display data. */
#define OLED_COMMANDS 0x00u
#define OLED_DATA 0x40u

static uint8_t g_address;
static bool g_present;
static uint8_t g_frame[URDOS_OLED_PAGES][128];

static const uint8_t g_font[][5] = {
#include "oled_font.inc"
};

static bool write(const uint8_t *octets, size_t len)
{
    return i2c_write_timeout_us(OLED_I2C, g_address, octets, len, false, OLED_TIMEOUT_US) == (int)len;
}

/*
 * The application note's initialization flow (Rev 0.4, Figure 2), in its order, with the display off first (AEh, clause
 * 10.1.12) and horizontal addressing (20h 00h, clause 10.1.3) so that a page is one run of 128 octets:
 * multiplex ratio 64 (A8h 3Fh), no display offset (D3h 00h), start line 0 (40h), segment re-map and COM scan from COM63
 * (A1h, C8h: the module's glass upright), COM pins in the alternative layout of Table 10-3 (DAh 12h, the usual one of a
 * 128 by 64 module; 02h if the rows come out interleaved), contrast 7Fh (81h), the RAM shown (A4h), not inverted (A6h),
 * the oscillator at its reset value (D5h 80h), the charge pump on (8Dh 14h, which the note asks before AFh), display on.
 */
static const uint8_t g_start[] = {
    OLED_COMMANDS, 0xAEu, 0x20u, 0x00u, 0xA8u, 0x3Fu, 0xD3u, 0x00u, 0x40u, 0xA1u, 0xC8u, 0xDAu, 0x12u,
    0x81u, 0x7Fu, 0xA4u, 0xA6u, 0xD5u, 0x80u, 0x8Du, 0x14u, 0xAFu,
};

bool urdos_oled_start(void)
{
    static const uint8_t addresses[2] = { 0x3Cu, 0x3Du }; /* "0111100" or "0111101" (clause 8.1.5 a, the slave address) */
    size_t i;

    i2c_init(OLED_I2C, OLED_BAUD);
    gpio_set_function(OLED_SDA, GPIO_FUNC_I2C);
    gpio_set_function(OLED_SCL, GPIO_FUNC_I2C);
    gpio_pull_up(OLED_SDA);
    gpio_pull_up(OLED_SCL);
    g_present = false;
    for (i = 0u; i < sizeof(addresses) && !g_present; i++) {
        g_address = addresses[i];
        g_present = write(g_start, sizeof(g_start));
    }
    memset(g_frame, 0, sizeof(g_frame));
    return g_present;
}

bool urdos_oled_present(void)
{
    return g_present;
}

static void draw_line(uint8_t page, const char *line)
{
    size_t i;

    memset(g_frame[page], 0, sizeof(g_frame[page]));
    for (i = 0u; i < URDOS_DISPLAY_COLUMNS && line[i] != '\0'; i++) {
        uint8_t c = (uint8_t)line[i];
        const uint8_t *glyph = g_font[(c >= 0x20u && c <= 0x7Eu) ? c - 0x20u : '?' - 0x20u];

        /* A cell of 6 columns: the 5 of the glyph and one blank. */
        memcpy(&g_frame[page][i * 6u], glyph, 5u);
    }
}

void urdos_oled_draw(const urdos_display_text *text)
{
    uint8_t page;

    draw_line(0u, text->header);
    /* The header underlined: the row below its glyphs (bit 7 of page 0). */
    for (size_t x = 0u; x < 128u; x++) {
        g_frame[0][x] |= 0x80u;
    }
    for (page = 1u; page < URDOS_OLED_PAGES; page++) {
        draw_line(page, (page - 1u < text->count) ? text->log[page - 1u] : "");
    }
}

bool urdos_oled_send_page(uint8_t page)
{
    uint8_t window[] = { OLED_COMMANDS, 0x21u, 0x00u, 0x7Fu, 0x22u, page, page }; /* clauses 10.1.4 and 10.1.5 */
    uint8_t data[1u + 128u];

    if (!g_present || page >= URDOS_OLED_PAGES) {
        return false;
    }
    data[0] = OLED_DATA;
    memcpy(&data[1], g_frame[page], 128u);
    if (!write(window, sizeof(window)) || !write(data, sizeof(data))) {
        g_present = false;
    }
    return g_present;
}
