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

/* UrdOS: the Answer To Reset. TS 102 221 v18.4 clause 6.3. */
#ifndef URDOS_ATR_H
#define URDOS_ATR_H

#include <stddef.h>
#include <stdint.h>

#include "urdos/features.h"

/*
 * TS, T0, TA1, TD1, TD2, TA3, TB3, TD3, TA4, TB4 (with T = 1 offered), seven historical bytes and the status indicator's
 * two of a card in the termination state (URDOS_ATR_TERMINATED), TCK.
 */
#define URDOS_ATR_MAX 20u

/* Writes the ATR for the given features; returns its length, 0 when cap is too small. */
size_t urdos_atr_build(const urdos_features *features, uint8_t *out, size_t cap);
/*
 * What a contact layer offers beside T = 0. URDOS_ATR_T1: T = 1 as the second protocol with its interface
 * bytes (TS 102 221 v18.4 Annex D example 2); URDOS_ATR_LSI: LSIs supported (Table 6.7 b8 and b1, clause 7.5).
 */
#define URDOS_ATR_T1 0x01u
#define URDOS_ATR_LSI 0x02u
/*
 * The first TB for T = 1 that URDOS_ATR_T1 sends (core/src/atr.c): BWI 4 in b8 to b5,
 * CWI 5 in b4 to b1. A contact port times its blocks from it (ports/pico2/t1_port.h).
 */
#define URDOS_ATR_T1_TB 0x45u
/*
 * Row A143: not an interface but the card's state, given by urdos_card_atr. The card's file system in the
 * termination state (TERMINATE CARD USAGE, TS 102 222 v17.1 clause 6.9.1: "The termination state should be indicated in
 * the ATR"): the historical bytes end with the status indicator, life cycle status '0C'.
 */
#define URDOS_ATR_TERMINATED 0x04u
size_t urdos_atr_build_offer(const urdos_features *features, uint8_t interfaces, uint8_t *out, size_t cap);
/* The first TB after T = 15 that urdos_atr_build_offer writes for these features and interfaces (Table 6.7); 0: none. */
uint8_t urdos_atr_global_tb(const urdos_features *features, uint8_t interfaces);

#endif
