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
 * UrdOS on the Pico 2: the 0.96 inch SSD1306 display of 128 by 64 pixels on I2C1, SDA on GP6 and SCL on GP7
 * (hardware/urdos-pico-card-wiring-mermaid.md; RP2350 datasheet GPIO function table: GPIO6 F3 I2C1 SDA, GPIO7 F3 I2C1
 * SCL). It never stands in the card's way: every transfer has a time limit, a display that does not answer is left alone
 * until the next power-up, and the screen is sent one page (128 octets) at a time, between frames of the link.
 */
#ifndef URDOS_PICO2_OLED_H
#define URDOS_PICO2_OLED_H

#include <stdbool.h>
#include <stdint.h>

#include "display_text.h"

#define URDOS_OLED_PAGES 8u

/* The display started (address 0x3C, else 0x3D); false when neither answers. */
bool urdos_oled_start(void);
bool urdos_oled_present(void);
/* The text drawn into the frame in RAM; nothing is sent. */
void urdos_oled_draw(const urdos_display_text *text);
/* One page of the frame sent; false when the display stopped answering (it is then left alone). */
bool urdos_oled_send_page(uint8_t page);

#endif
