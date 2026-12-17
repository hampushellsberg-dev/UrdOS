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
 * UrdOS: the power bench on the workstation (register page UX-57), in urdos-host built with the meson option
 * bench_power only. It answers the bench's command with a model's values, flagged simulated in every report, so that a
 * runner can be tried without a board: VSYS and C1 at fixed levels, lower while a load runs, the board's facts as the
 * options say. The load is the core's (core/src/bench_power.c) on one core, its scratch area a RAM copy of the Pico 2's
 * (ports/pico2/board.h PICO2_BENCH_SCRATCH_*).
 *
 *   --bench <spec>   a list of words with commas, each optional:
 *                    vbus        VBUS present in every report (the run invalid)
 *                    bor         the board's last start was a brown-out (CHIP_RESET HAD_BOR)
 *                    brownouts=N the brown-out count
 *                    vsys=MV     VSYS at rest (default 4650)
 *                    c1=MV       C1 at rest (default 4950)
 *                    sag=MV      how far both fall while a load runs (default 300)
 */
#ifndef URDOS_HOST_BENCH_H
#define URDOS_HOST_BENCH_H

#include <stdbool.h>

#include "urdos/card.h"

/* The bench given to the card, with `spec` (NULL: the defaults). False: a word of the spec it does not know. */
bool host_bench_attach(urdos_card *card, const char *spec);

#endif
