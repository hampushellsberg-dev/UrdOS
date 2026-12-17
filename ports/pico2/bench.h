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
 * UrdOS on the Pico 2: the power bench's port (register page UX-57), in a firmware built with CMake
 * URDOS_BENCH_POWER=ON only, against a cross build with the meson option bench_power. It samples VSYS (ADC3) and C1 (ADC0)
 * by DMA during every command, reads VBUS sense, CHIP_RESET and BOD, counts brown-outs in RAM that no start clears, and
 * runs the load on both cores and the scratch area of board.h.
 */
#ifndef URDOS_PICO2_BENCH_H
#define URDOS_PICO2_BENCH_H

#include "urdos/card.h"

/* Core 1 has a stack of its own for the load's signatures: the stack gate's measure of pico2_bench_core1 is held to it. */
#define PICO2_BENCH_CORE1_STACK 0x2000u

/* The bench set up and given to the card, core 1 started; first thing after the card's init (main.c). */
void pico2_bench_attach(urdos_card *card);

#endif
