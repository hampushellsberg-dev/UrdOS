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
 * UrdOS on the Raspberry Pi Pico 2 (RP2350A): what the board is, as
 * constants. The Pico 2 is the board: over USB first, the paddle later.
 *
 * Nothing here is firmware. Every value is read from the RP2350
 * datasheet, the Pico 2 datasheet and the W25Q32RV datasheet.
 */
#ifndef URDOS_PICO2_BOARD_H
#define URDOS_PICO2_BOARD_H

#include "urdos/atr.h"
#include "urdos/features.h"

/* Flash: 4 MB, executed in place from this address. Programmed in pages, erased in sectors. */
#define PICO2_FLASH_BASE 0x10000000u
#define PICO2_FLASH_SIZE 0x00400000u
#define PICO2_FLASH_PAGE 256u
#define PICO2_FLASH_SECTOR 4096u
/* The longest a sector erase and a page program may take, and the cycles a sector is good for at least. */
#define PICO2_FLASH_SECTOR_ERASE_MS_MAX 240u
#define PICO2_FLASH_PAGE_PROGRAM_MS_MAX 2u
#define PICO2_FLASH_CYCLES_MIN 100000u
/*
 * The flash layout: the boot area of 64 KB (the boot code, the records and the carry of an OS update
 * build, ports/pico2/osboot.h), two firmware slots of 0x138000 each (a 4 KB header sector and 1,273,856
 * octets of payload) from 0x010000, and the store's area of 1.5 MB from 0x280000 to the flash's end. A
 * default build's firmware is at the flash's start, as the bootrom starts it, and fits a slot's payload.
 */
#define PICO2_FIRMWARE_SIZE 0x00138000u
#define PICO2_STORE_AREA_OFFSET 0x00280000u
#define PICO2_STORE_AREA_SIZE (PICO2_FLASH_SIZE - PICO2_STORE_AREA_OFFSET)
/*
 * The life-cycle unit (urdos/lifecycle.h) is the store area's last sector, the store its 383 sectors
 * before it (the layout leaves no sector outside the boot area, the slots and the store's 1.5 MB,
 * and every one of the boot area's sectors is taken; neither firmware form reaches the store area).
 */
#define PICO2_STORE_OFFSET PICO2_STORE_AREA_OFFSET
#define PICO2_STORE_BASE (PICO2_FLASH_BASE + PICO2_STORE_OFFSET)
#define PICO2_STORE_SIZE (PICO2_STORE_AREA_SIZE - PICO2_FLASH_SECTOR)
#define PICO2_LC_OFFSET (PICO2_STORE_OFFSET + PICO2_STORE_SIZE)
_Static_assert(PICO2_STORE_AREA_SIZE == 0x00180000u, "a store area of 1.5 MB, 384 sectors");
_Static_assert(PICO2_STORE_SIZE == 383u * PICO2_FLASH_SECTOR, "the store: the area's sectors but its last");
_Static_assert(PICO2_LC_OFFSET + PICO2_FLASH_SECTOR == PICO2_FLASH_SIZE, "the life-cycle unit is the flash's last sector");
_Static_assert(0x00010000u + 2u * PICO2_FIRMWARE_SIZE == PICO2_STORE_AREA_OFFSET, "the boot area and two slots end where the store's area begins");
#define PICO2_RAM_BASE 0x20000000u
#define PICO2_RAM_SIZE 0x00082000u

/*
 * Register page UX-57: the power bench's scratch area, which a build with the option bench_power (CMake
 * URDOS_BENCH_POWER, never a release build) erases and programs under load. 64 sectors (256 KB) at 0x200000, inside the
 * second firmware slot (0x148000 to 0x280000): a default build has its firmware at the flash's start, held by its linker
 * script to a slot's payload (default/pico_flash_region.ld, 1,273,856 octets, so below 0x137000), and uses no slot beyond
 * it; the OS update build stages images in the second slot, so the Pico 2's CMake refuses the bench with URDOS_OS_UPDATE
 * or URDOS_EVERY_OPTION. The area ends 256 KB before the store's area (0x280000, the store and the life-cycle unit), and
 * begins 0xB8000 octets after the end of the first slot. Every operation of the load is held to it before the flash is
 * asked (core/src/bench_power.c urdos_bench_in_area); tests/test_bench_power.c test_board_map walks the whole flash.
 * Wear (expected, not measured): a load of 1000 ms erases a sector about every 100 ms (an erase of 30 ms typical, 16
 * pages, one signature), so some 10 a load; at a load every 5 s that is 7,200 erases an hour, 113 a sector, and the
 * 100,000 cycles of PICO2_FLASH_CYCLES_MIN last some 880 hours of bench. The area's sequence (the report's
 * SCRATCH_SEQUENCE) counts its erases across starts, so a run's wear is read, not guessed.
 */
#define PICO2_BENCH_SCRATCH_OFFSET 0x00200000u
#define PICO2_BENCH_SCRATCH_SECTORS 64u
#define PICO2_BENCH_SCRATCH_SIZE (PICO2_BENCH_SCRATCH_SECTORS * PICO2_FLASH_SECTOR)
_Static_assert(PICO2_BENCH_SCRATCH_OFFSET % PICO2_FLASH_SECTOR == 0u, "the scratch area begins on a sector");
_Static_assert(PICO2_BENCH_SCRATCH_OFFSET >= 0x00010000u + PICO2_FIRMWARE_SIZE, "the scratch area is past the first slot");
_Static_assert(PICO2_BENCH_SCRATCH_OFFSET + PICO2_BENCH_SCRATCH_SIZE <= PICO2_STORE_AREA_OFFSET, "the scratch area ends before the store's area");

/*
 * A later front end, each contact behind a level translator and the supply read
 * by the ADC, GPIO numbers of the RP2350: written down for that front end and not
 * used by the firmware, which runs on the paddle's GP4, GP1 and GP2 (contact.c).
 */
#define PICO2_PIN_RST 18u       /* C2, one-way into the board */
#define PICO2_PIN_IO 19u        /* C7, open drain both ways */
#define PICO2_PIN_CLK_GPIN 20u  /* C3, second tap: clock input GPIN0 */
#define PICO2_PIN_CLK 21u       /* C3: PWM slice 2, channel B, counts its rising edges */
#define PICO2_PIN_VCC_SENSE 26u /* C1 through a resistor: ADC0 tells the supply class */

/*
 * UX-57: what the power bench reads. VSYS on GPIO29, ADC channel 3, divided by three on the board (Pico 2
 * datasheet section 3.1, p9: "Used in ADC mode (ADC3) to measure VSYS/3"; section 5.4, p16); VBUS sense on GPIO24 ("high
 * if VBUS is present, else low", p9). C1 on PICO2_PIN_VCC_SENSE, ADC channel 0, through a divider of
 * PICO2_C1_SENSE_NUM / PICO2_C1_SENSE_DEN: the RP2350's ADC input must not exceed IOVDD, 3.3 V (RP2350 datasheet clause
 * 6.1.5), and C1 is up to 5.5 V in class A, so the bench reads C1 through a divider by two (two equal resistors, C1 to
 * GPIO26 to GND), which is not part of the board's standard wiring: until it is fitted
 * the C1 columns of a report mean nothing, and GPIO26 is left as an input with nothing on it.
 */
#define PICO2_PIN_VSYS_SENSE 29u
#define PICO2_ADC_VSYS 3u
#define PICO2_ADC_C1 0u
#define PICO2_PIN_VBUS_SENSE 24u
#define PICO2_C1_SENSE_NUM 2u
#define PICO2_C1_SENSE_DEN 1u

/*
 * What the card says of its electrical interface with the front end the firmware runs on, the one description
 * main.c's contact card and the cross probe both use: the paddle, I/O, CLK and RST through 1 kOhm on GP4, GP1
 * and GP2 (contact.c PIN_IO, PIN_CLK, PIN_RST), the board powered from the terminal's C1 through a 1N5819 into
 * VSYS. Class B alone: it is the class the board runs on from the terminal's supply (VSYS 2.36 V at the least,
 * above the RT6150's 1.8 V); at class C VSYS is below it and the board is mute, so a terminal that follows TS
 * 102 221 v18.4 clause 6.2.0 comes back at class B; class A is not claimed until it is measured on the
 * terminal's supply (the bench's P6), since GP1, GP2 and GP4 take 5 V only while the chip's I/O supply is 3.3
 * V (RP2350 datasheet p1332 and p1336), which it is not while the reader's own supply rises. Table 6.1's note
 * allows one class alone. Clock stop "not supported": contact.c has no handling of a stopped clock (it
 * measures CLK once after RST and times every character from that figure, so a clock that stops and resumes at
 * another rate is not followed, and no clock stop has been run on the board), so the firmware claims none;
 * clause 6.6 asks a card with any class but A to support clock stop, and this departure is deviation UD-01 of
 * the register. TA1 PICO2_TA1: '11' (F=372, D=1) with T = 0 alone in the release build (the offer the rig has
 * run); the build switch -DPICO2_T1_OFFER=1 makes it '95' (F=512, D=16) with T = 1, the default once the bench
 * session has run (512,16) and T = 1 on the board. With '95' a PPS may ask '94' or '95', the two pairs TS 102
 * 221 v18.4 clause 6.3.2 makes mandatory: the PIO's divider times each pair from the clock measured before the
 * ATR (contact.c set_speed). '96' (512,32), which TS 31.101 v19 names (speed enhancement,
 * 6A.3.2), is built (the PPS takes it where TA1 offers it, core/src/iso_t0.c pps1_d)
 * and is one definition away (-DPICO2_TA1=0x96u); it is not the default, since coverage row A125 records
 * (512,32) on the board after the release and after the bench has measured it on the reader's supply. D = 64
 * is not offered (Table 6.6's edges are not measured on the paddle); register page UD-02. With the switch T =
 * 1 is offered second, after T = 0 (PICO2_INTERFACES, urdos/atr.h URDOS_ATR_T1; TS 102 221 v18.4 clause 7.2.3,
 * Annex D example 2), and runs after a PPS that selects it (ports/pico2/t1_port.h). The TA after T=15 is then
 * '02' (TS 102 230-1 v17.3 clause 6.3.4.2 gives its coding: b8 b7 the clock stop, b6 to b1 the classes) and
 * the UICC characteristics byte '20' (TS 102 221 v18.4 Table 11.6).
 *
 * The current: EF UMPC and an ADF's application power consumption (clause 13.6, Table 13.8; clause
 * 11.1.1.4.6.2) carry the most the board draws from C1, within the 50 mA of Table 6.3 for class B.
 * PICO2_SUPPLY_MA is EXPECTED, not measured: the bench list's expected maximum for class B (34.3 mA at 2.7
 * V, from 47 to 81 mW of the board over VSYS, the bench list) rounded up to 35 mA. The bench's P2 measures
 * it, and its measured maximum, a store write included (P2 step 4), replaces this figure (register page
 * UD-32). tests/test_pico2_board.c holds all of it against the ATR and the MF's FCP the card sends with it.
 */
#define PICO2_SUPPLY_MA 35u
_Static_assert(PICO2_SUPPLY_MA >= 10u && PICO2_SUPPLY_MA <= 50u, "TS 102 221 v18.4 Table 6.3: '0A' to 50 mA in class B");

/*
 * The board's TA1 and what its contact layer offers beside T = 0 (urdos/atr.h): '11' and T = 0 alone in
 * the release; -DPICO2_T1_OFFER=1, the build switch, gives '95' and T = 1, the offer the HIL session
 * and the bench run before it becomes the default. PICO2_OPTION_TA1 and PICO2_OPTION_INTERFACES name
 * the switch's offer for the tests, which hold both offers whichever the build takes.
 */
#define PICO2_OPTION_TA1 0x95u
#define PICO2_OPTION_INTERFACES URDOS_ATR_T1
#ifndef PICO2_T1_OFFER
#define PICO2_T1_OFFER 0
#endif
#ifndef PICO2_TA1
#if PICO2_T1_OFFER
#define PICO2_TA1 PICO2_OPTION_TA1
#else
#define PICO2_TA1 0x11u
#endif
#endif
_Static_assert(PICO2_TA1 == 0x11u || PICO2_TA1 == 0x95u || PICO2_TA1 == 0x96u,
               "the board offers (372,1), (512,16) or (512,32), never D = 64 (Table 6.6)");
#ifndef PICO2_INTERFACES
#if PICO2_T1_OFFER
#define PICO2_INTERFACES PICO2_OPTION_INTERFACES
#else
#define PICO2_INTERFACES 0u
#endif
#endif
_Static_assert((PICO2_INTERFACES & ~URDOS_ATR_T1) == 0u, "the board's contact layer offers T = 1 or nothing beside T = 0");

static inline urdos_features pico2_features(const urdos_features *build)
{
    urdos_features board = *build;

    board.voltage_classes = URDOS_VOLTAGE_CLASS_B;
    board.clock_stop = URDOS_CLOCK_STOP_NOT_SUPPORTED;
    board.ta1 = PICO2_TA1;
    board.max_power_ma = PICO2_SUPPLY_MA;
    return board;
}

/* The names the link probe of the cross build goes by, the same in every board's header. */
#define URDOS_BOARD_STORE_BASE PICO2_STORE_BASE
#define URDOS_BOARD_STORE_SIZE PICO2_STORE_SIZE
#define URDOS_BOARD_FLASH_PAGE PICO2_FLASH_PAGE
#define URDOS_BOARD_FLASH_SECTOR PICO2_FLASH_SECTOR
#define urdos_board_features pico2_features

#endif
