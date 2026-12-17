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
 * UrdOS: the card's fault count (urdos/applet_rt.h, "the card's fault count"; register UX-05).
 *
 * Written once on UrdOS's side and built in every build, with the applet runtime and without it. The card
 * counts there every fault a countermeasure detects (core/src/card.c), and the runtime counts its own through
 * the same three functions; neither the runtime nor the stub of a build without one carries a count of its own.
 *
 * Two items of the platform (urdos/platform.h): the count, a version octet then the count big-endian in two octets and
 * the source of the last fault; and the limit at which the card terminates, two octets big-endian.
 */
#include "urdos/applet_rt.h"
#include "urdos/platform.h"
#include "urdos/tx.h"

#define COUNT_FORMAT 1u
#define COUNT_OCTETS 4u

bool urdos_applet_rt_fault_count(const urdos_platform *platform, uint16_t *count, uint8_t *source)
{
    uint8_t item[COUNT_OCTETS];
    size_t got = 0u;

    if (platform == NULL) {
        return false;
    }
    /* A count of another length or format reads as none: the next fault writes it again from 1. */
    if (!urdos_platform_get(platform, URDOS_PLATFORM_FAULTS, item, sizeof(item), &got) || got != COUNT_OCTETS || item[0] != COUNT_FORMAT) {
        return false;
    }
    if (count != NULL) {
        *count = (uint16_t)((uint16_t)(item[1] << 8) | item[2]);
    }
    if (source != NULL) {
        *source = item[3];
    }
    return true;
}

bool urdos_applet_rt_fault_record(urdos_platform *platform, urdos_tx *tx, uint8_t source)
{
    uint8_t item[COUNT_OCTETS];
    uint16_t now = 0u;

    if (platform == NULL || tx == NULL) {
        return false;
    }
    /*
     * The faulted command keeps nothing: its transaction is aborted before anything else, and the count is written in a
     * transaction of its own (UX-05, "what it changes on the card").
     */
    urdos_tx_abort(tx);
    if (!urdos_tx_begin(tx)) {
        return false;
    }
    /* A count that does not read starts again from zero, so that the fault is counted all the same. */
    if (!urdos_applet_rt_fault_count(platform, &now, NULL)) {
        now = 0u;
    }
    /* The count stops at its largest value: it never wraps back to a small one. */
    now = (now == 0xFFFFu) ? now : (uint16_t)(now + 1u);
    item[0] = COUNT_FORMAT;
    item[1] = (uint8_t)(now >> 8);
    item[2] = (uint8_t)(now & 0xFFu);
    item[3] = source;
    if (urdos_platform_put(platform, URDOS_PLATFORM_FAULTS, item, sizeof(item)) != URDOS_PLATFORM_OK) {
        urdos_tx_abort(tx);
        return false;
    }
    return urdos_tx_commit(tx);
}

uint16_t urdos_applet_rt_fault_limit(const urdos_platform *platform)
{
    uint8_t item[2];
    size_t got = 0u;

    /* No limit in the image, or one of another length: the default (urdos-build isd_r.fault_limit, UX-05). */
    if (platform == NULL || !urdos_platform_get(platform, URDOS_PLATFORM_FAULT_LIMIT, item, sizeof(item), &got) || got != sizeof(item)) {
        return URDOS_FAULT_LIMIT_DEFAULT;
    }
    return (uint16_t)((uint16_t)(item[0] << 8) | item[1]);
}
