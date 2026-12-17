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
 * UrdOS: the card's TERMINATED state and the wipe (urdos/lifecycle.h).
 */
#include "urdos/lifecycle.h"

#include <string.h>

#include "urdos/card.h"

/* The marker and the wipe's record: the first octets of their program units, the rest programmed to 0x00. */
static const uint8_t MARKER[16] = { 'U', 'r', 'd', 'O', 'S', ' ', 'T', 'E', 'R', 'M', 'I', 'N', 'A', 'T', 'E', 'D' };
static const uint8_t RECORD[16] = { 'U', 'r', 'd', 'O', 'S', ' ', 'W', 'I', 'P', 'E', 'D', ' ', 'O', 'V', 'E', 'R' };

bool urdos_lc_usable(const urdos_flash *lc)
{
    return lc != NULL && lc->read != NULL && lc->program != NULL && lc->erase != NULL && lc->program_unit >= sizeof(MARKER) &&
           lc->program_unit <= URDOS_STORE_PAGE_MAX && lc->erase_unit >= 2u * (uint32_t)lc->program_unit &&
           lc->size >= lc->erase_unit;
}

/* Whether `len` octets at `at` are all erased, read twice and judged in two ways. */
static bool erased(const urdos_flash *f, uint32_t at, size_t len)
{
    uint8_t a[URDOS_STORE_PAGE_MAX];
    uint8_t b[URDOS_STORE_PAGE_MAX];
    volatile uint8_t ones = 0xFFu;
    volatile uint8_t any = 0u;
    size_t i;

    if (len > sizeof(a) || !f->read(f->ctx, at, a, len) || !f->read(f->ctx, at, b, len)) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        ones = (uint8_t)(ones & a[i]);
        any = (uint8_t)(any | (uint8_t)~b[i]);
    }
    return ones == 0xFFu && any == 0u;
}

/* Whether the program unit at `at` holds `pattern` and zeroes, read twice. */
static bool holds(const urdos_flash *f, uint32_t at, const uint8_t pattern[16])
{
    uint8_t a[URDOS_STORE_PAGE_MAX];
    uint8_t b[URDOS_STORE_PAGE_MAX];
    uint8_t want[URDOS_STORE_PAGE_MAX];

    memset(want, 0, sizeof(want));
    memcpy(want, pattern, 16u);
    if (!f->read(f->ctx, at, a, f->program_unit) || !f->read(f->ctx, at, b, f->program_unit)) {
        return false;
    }
    return memcmp(a, want, f->program_unit) == 0 && memcmp(b, want, f->program_unit) == 0;
}

static bool put(const urdos_flash *f, uint32_t at, const uint8_t pattern[16])
{
    uint8_t page[URDOS_STORE_PAGE_MAX];

    memset(page, 0, sizeof(page));
    memcpy(page, pattern, 16u);
    if (f->working != NULL) {
        f->working(f->ctx);
    }
    return f->program(f->ctx, at, page, f->program_unit);
}

bool urdos_lc_terminated(const urdos_flash *lc)
{
    /* A unit the port gave in a geometry that cannot serve is none (the port's error, no fault). */
    if (!urdos_lc_usable(lc)) {
        return false;
    }
    /* One that does not read is no proof of OPERATIONAL. */
    return !erased(lc, 0u, lc->program_unit);
}

bool urdos_lc_terminate(const urdos_flash *lc)
{
    if (!urdos_lc_usable(lc)) {
        return false;
    }
    /* A marker already there (or damaged) is not programmed again: a program only clears bits, and any is TERMINATED. */
    if (erased(lc, 0u, lc->program_unit)) {
        (void)put(lc, 0u, MARKER);
    }
    return urdos_lc_terminated(lc);
}

bool urdos_lc_wiped(const urdos_flash *lc)
{
    return urdos_lc_usable(lc) && holds(lc, lc->program_unit, RECORD);
}

bool urdos_lc_wipe(const urdos_flash *lc, const urdos_flash *store)
{
    uint32_t unit;
    uint32_t at;
    bool clean;

    if (!urdos_lc_terminated(lc) || !urdos_lc_usable(lc) || store == NULL || store->erase_unit == 0u || store->erase == NULL ||
        store->read == NULL) {
        return false;
    }
    if (urdos_lc_wiped(lc)) {
        return true;
    }
    for (unit = 0u; unit + store->erase_unit <= store->size; unit += store->erase_unit) {
        clean = true;
        for (at = 0u; at < store->erase_unit && clean; at += URDOS_STORE_PAGE_MAX) {
            uint32_t len = store->erase_unit - at;

            clean = erased(store, unit + at, (len < URDOS_STORE_PAGE_MAX) ? len : URDOS_STORE_PAGE_MAX);
        }
        if (clean) {
            continue;
        }
        if (store->working != NULL) {
            store->working(store->ctx);
        }
        if (!store->erase(store->ctx, unit)) {
            return false;
        }
    }
    /* A record that a cut left half programmed reads as no record: the next start goes round again and programs nothing new over it. */
    if (!erased(lc, lc->program_unit, lc->program_unit) || !put(lc, lc->program_unit, RECORD)) {
        return false;
    }
    return urdos_lc_wiped(lc);
}

bool urdos_board_silent(struct urdos_card *card)
{
    if (card == NULL || !urdos_card_terminated(card)) {
        return false;
    }
    urdos_card_power_off(card);
    return true;
}
