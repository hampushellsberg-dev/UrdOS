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
 * urdos/lifecycle.h: the card's TERMINATED state and the wipe
 * that follows it.
 *
 * The state lives in an erase unit of its own, outside the store, so that the wipe can erase the whole store and leave
 * the state standing: the life-cycle unit. Its first program unit is the marker: all erased is OPERATIONAL, anything
 * else TERMINATED, so a marker a power cut left half programmed, or one a fault damaged, reads as TERMINATED (fail
 * closed). Its second program unit records that the wipe ended; only the exact record counts, so a damaged one sends
 * the wipe round again, which erases only the units that are not erased already.
 *
 * Order (GPCS v2.4 clause 5.1.1.5: TERMINATED is irreversible): the marker is programmed first, in one program, and is
 * durable from then on; the wipe follows and is carried on at every start until its record is there. A card cut at any
 * point after the marker starts TERMINATED and is never alive again.
 */
#ifndef URDOS_LIFECYCLE_H
#define URDOS_LIFECYCLE_H

#include <stdbool.h>

#include "urdos/store.h"

/* Whether `lc` can serve as the life-cycle unit: one erase unit that holds at least two program units of the store's size range. */
bool urdos_lc_usable(const urdos_flash *lc);
/* TERMINATED: the marker is not all erased in either of two readings, or does not read. NULL, or a unit that is not usable: false. */
bool urdos_lc_terminated(const urdos_flash *lc);
/* The marker programmed; true when it then reads TERMINATED. */
bool urdos_lc_terminate(const urdos_flash *lc);
/* Whether the wipe's record is there exactly, in both of two readings. */
bool urdos_lc_wiped(const urdos_flash *lc);
/*
 * The wipe, on a TERMINATED unit only: every erase unit of `store` that is not all erased is erased, then the record is
 * programmed. True when the record is there (at once, when it was already). Called again after any cut.
 */
bool urdos_lc_wipe(const urdos_flash *lc, const urdos_flash *store);

struct urdos_card;
/*
 * A board's card after termination ("on the Pico 2 a terminated card starts no OS and gives no ATR at all, so nothing
 * on it can be talked to"): true when `card` is TERMINATED, after the wipe has been carried on (urdos_card_power_off
 * on a TERMINATED card: the life-cycle unit's wipe to its record, then the card's RAM); the board then answers
 * nothing more on any route. A port asks it at its start and after every answer, so that a command that terminates
 * the card gets its answer and nothing follows it. False for a card that lives, and for NULL.
 */
bool urdos_board_silent(struct urdos_card *card);

#endif
