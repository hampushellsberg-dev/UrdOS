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
 * UrdOS on the Bus Pirate 6 (RP2350B): what the board is, as constants.
 *
 * Not built: the Bus Pirate is skipped; the board is the
 * Pico 2. Kept as it was read, for the record; nothing includes it.
 *
 * Nothing here is firmware. Every value is read from the board's schematic for
 * REV 2, its hardware page, the W25Q128JV datasheet and the RP2350 datasheet.
 * A board in hand is checked against that schematic before it is wired.
 */
#ifndef URDOS_BUSPIRATE6_BOARD_H
#define URDOS_BUSPIRATE6_BOARD_H

#include "urdos/features.h"

/* Flash: 16 MB, executed in place from this address. Programmed in pages, erased in sectors. */
#define BP6_FLASH_BASE 0x10000000u
#define BP6_FLASH_SIZE 0x01000000u
#define BP6_FLASH_PAGE 256u
#define BP6_FLASH_SECTOR 4096u
/* The longest a sector erase and a page program may take, and the cycles a sector is good for at least. */
#define BP6_FLASH_SECTOR_ERASE_MS_MAX 400u
#define BP6_FLASH_PAGE_PROGRAM_MS_MAX 3u
#define BP6_FLASH_CYCLES_MIN 100000u
/* The first megabyte is the firmware slot and the three after it the store, as on the Pico 2; the rest is not used. */
#define BP6_FIRMWARE_SIZE 0x00100000u
#define BP6_STORE_BASE (BP6_FLASH_BASE + BP6_FIRMWARE_SIZE)
#define BP6_STORE_SIZE 0x00300000u
#define BP6_RAM_BASE 0x20000000u
#define BP6_RAM_SIZE 0x00082000u

_Static_assert(BP6_FIRMWARE_SIZE + BP6_STORE_SIZE <= BP6_FLASH_SIZE, "firmware slot and store fit the flash");
_Static_assert(BP6_STORE_SIZE % BP6_FLASH_SECTOR == 0u, "the store is whole sectors");

/*
 * The eight lines of the main connector, IO0 to IO7 on its pins 2 to 9. Each goes through a
 * buffer with a direction pin: low listens, which is also what the pin is while the chip is in
 * reset; high drives the line with what the data pin has. A second buffer that only listens
 * brings every line to one more pin. GPIO numbers of the RP2350.
 */
#define BP6_LINES 8u
#define BP6_PIN_DIRECTION(line) (0u + (line))
#define BP6_PIN_DATA(line) (8u + (line))
#define BP6_PIN_LISTEN(line) (20u + (line))

/* The card contacts on those lines. The clock is on two of them, for the two ways the chip takes it. */
#define BP6_LINE_CLK_GPIN 0u  /* C3: the line's listening pin, GPIO20, is the clock input GPIN0 */
#define BP6_LINE_CLK_COUNT 1u /* C3 again: GPIO9 and GPIO21 are B channels of PWM slices and count rising edges */
#define BP6_LINE_RST 2u       /* C2 */
#define BP6_LINE_IO 3u        /* C7: listens, or pulls the line low through its direction pin; never driven high */

/*
 * Pin 1 of the connector takes C1, the terminal's supply, as the reference of the buffers. The
 * board measures it and every line through a 16-way switch on one ADC input; which input of the
 * switch is which is read from the schematic when the measurement is written.
 */
#define BP6_PIN_MEASURE 46u
#define BP6_PIN_MEASURE_SELECT(bit) (38u + (bit))

/*
 * What UrdOS holds at the off level from its first instruction. The board has a supply output
 * of its own on pin 1: a low on the first of these pins or a high on the second switches it
 * on, and with the paddle in a terminal that would feed the terminal's supply contact. The
 * third switches the pull-ups of all eight lines on with a low; the terminal has the pull-up
 * the I/O line needs. The board pulls the first and the third to their off level, but while
 * the chip is in reset that is against the chip's own pull-down (36 to 113 kilohm against 10
 * kilohm on the first, against 100 kilohm on the third). The first is then 0.27 V to 0.72 V
 * below its rail and the third between the logic levels: "off in reset" is expected of the
 * supply output and not known of the pull-ups until a board has been measured.
 */
#define BP6_PIN_SUPPLY_ENABLE_N 18u
#define BP6_PIN_SUPPLY_OVERRIDE 16u
#define BP6_PIN_PULLUPS_N 42u

/*
 * What the card says of its electrical interface with this front end. The buffers take more
 * than classes B and C by their datasheet; the card declares those two until the assembly has
 * been measured, and no clock stop until the firmware has shown that it survives one.
 */
static inline urdos_features bp6_features(const urdos_features *build)
{
    urdos_features board = *build;

    board.voltage_classes = URDOS_VOLTAGE_CLASS_B | URDOS_VOLTAGE_CLASS_C;
    board.clock_stop = URDOS_CLOCK_STOP_NOT_SUPPORTED;
    return board;
}

/* The names the link probe of the cross build goes by, the same in every board's header. */
#define URDOS_BOARD_STORE_BASE BP6_STORE_BASE
#define URDOS_BOARD_STORE_SIZE BP6_STORE_SIZE
#define URDOS_BOARD_FLASH_PAGE BP6_FLASH_PAGE
#define URDOS_BOARD_FLASH_SECTOR BP6_FLASH_SECTOR
#define urdos_board_features bp6_features

#endif
