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
 * UrdOS: the octets of an area, as the applet runtime reads and writes them (see
 * urdos/platform.h for what an area is and who owns it).
 *
 * A coordinate is an octet's place in its area, from 0. What lies inside the area's extent is read and written; what
 * lies outside is neither, so a runtime that asks past what it was promised is told no and never takes a page nobody
 * promised. A write is made only inside the platform's transaction that is open (the command's, or one the runtime
 * begins for an invocation after the command), and is kept or undone with it: a write the storage
 * refuses dooms that transaction (urdos/tx.h).
 *
 * A heap's handle (urdos_area_ref, one 16-bit cell) is its coordinate in granules of URDOS_AREA_GRANULE
 * octets, so 0xFFFF handles reach URDOS_AREA_HEAP_MOST octets and a heap is made no larger (urdos_platform_area_create).
 * Handle 0 is the null reference, so the heap's first granule is never an object's.
 */
#ifndef URDOS_AREA_H
#define URDOS_AREA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/platform.h"

/* S1: a heap's handle, one 16-bit cell; 0 names nothing. */
typedef uint16_t urdos_area_ref;
#define URDOS_AREA_REF_NULL ((urdos_area_ref)0u)

/* `len` octets from `at`; false outside the extent, or for an area that is not open. */
bool urdos_area_read(const urdos_area *area, uint32_t at, uint8_t *out, size_t len);
/*
 * `len` octets written from `at`. URDOS_PLATFORM_ERR_PARAMETER outside the extent or for an area that is not open,
 * URDOS_PLATFORM_ERR_STATE outside a transaction, URDOS_PLATFORM_ERR_STORAGE when the storage refused (the transaction
 * is doomed).
 */
urdos_platform_error urdos_area_write(urdos_area *area, uint32_t at, const uint8_t *data, size_t len);
/* `len` octets of `value` from `at`, with the answers of urdos_area_write: an object's first content without a buffer its size. */
urdos_platform_error urdos_area_fill(urdos_area *area, uint32_t at, uint8_t value, size_t len);
/*
 * A span of an open area read in pieces by a reader that counts from the span's start (the hashes of a load
 * file LOAD or a profile's PE-Application kept in a package area: core/src/sd_load.c, core/src/pkg_app.c).
 */
typedef struct {
    const urdos_area *area;
    uint32_t start; /* the span's first octet in the area */
    uint32_t size;  /* its octets */
} urdos_area_span;
/* `len` octets at `offset` of the span `ctx` (an urdos_area_span) into `out`; false past its end or when the area refuses. */
bool urdos_area_span_read(void *ctx, uint32_t offset, uint8_t *out, uint16_t len);

/* The coordinate of a handle: what it names, which a caller checks with urdos_area_ref_inside before it uses it. */
uint32_t urdos_area_ref_at(urdos_area_ref ref);
/* The handle of a coordinate of a heap: false for coordinate 0, one off a granule, past the extent, or not a heap. */
bool urdos_area_ref_of(const urdos_area *area, uint32_t at, urdos_area_ref *ref);
/* Whether `len` octets from what `ref` names lie inside the heap's extent; false for the null reference and for a package area. */
bool urdos_area_ref_inside(const urdos_area *area, urdos_area_ref ref, uint32_t len);

#endif
