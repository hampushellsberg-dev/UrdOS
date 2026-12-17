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

/* UrdOS: the octets of an area (urdos/area.h). */
#include "urdos/area.h"

static bool inside(const urdos_area *area, uint32_t at, size_t len)
{
    return area != NULL && area->open && at <= area->extent && len <= (size_t)(area->extent - at);
}

bool urdos_area_read(const urdos_area *area, uint32_t at, uint8_t *out, size_t len)
{
    if (!inside(area, at, len) || (out == NULL && len > 0u)) {
        return false;
    }
    return len == 0u || area->slice.storage.read(area->slice.storage.ctx, at, out, len);
}

urdos_platform_error urdos_area_write(urdos_area *area, uint32_t at, const uint8_t *data, size_t len)
{
    if (!inside(area, at, len) || (data == NULL && len > 0u)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    if (!area->slice.tx->open) {
        return URDOS_PLATFORM_ERR_STATE;
    }
    /* The slice dooms the transaction itself when the storage below refused (urdos/slice.h). */
    if (len > 0u && !area->slice.storage.write(area->slice.storage.ctx, at, data, len)) {
        urdos_tx_doom(area->slice.tx);
        return URDOS_PLATFORM_ERR_STORAGE;
    }
    return URDOS_PLATFORM_OK;
}

urdos_platform_error urdos_area_fill(urdos_area *area, uint32_t at, uint8_t value, size_t len)
{
    uint8_t chunk[32];
    size_t i;

    if (!inside(area, at, len)) {
        return URDOS_PLATFORM_ERR_PARAMETER;
    }
    for (i = 0u; i < sizeof(chunk); i++) {
        chunk[i] = value;
    }
    while (len > 0u) {
        size_t n = (len < sizeof(chunk)) ? len : sizeof(chunk);
        urdos_platform_error error = urdos_area_write(area, at, chunk, n);

        if (error != URDOS_PLATFORM_OK) {
            return error;
        }
        at += (uint32_t)n;
        len -= n;
    }
    return URDOS_PLATFORM_OK;
}

uint32_t urdos_area_ref_at(urdos_area_ref ref)
{
    return (uint32_t)ref * URDOS_AREA_GRANULE;
}

bool urdos_area_ref_of(const urdos_area *area, uint32_t at, urdos_area_ref *ref)
{
    if (area == NULL || !area->open || area->kind != (uint8_t)URDOS_AREA_HEAP || at == 0u || at % URDOS_AREA_GRANULE != 0u ||
        at >= area->extent || at / URDOS_AREA_GRANULE > 0xFFFFu) {
        return false;
    }
    *ref = (urdos_area_ref)(at / URDOS_AREA_GRANULE);
    return true;
}

bool urdos_area_ref_inside(const urdos_area *area, urdos_area_ref ref, uint32_t len)
{
    return area != NULL && area->kind == (uint8_t)URDOS_AREA_HEAP && ref != URDOS_AREA_REF_NULL && inside(area, urdos_area_ref_at(ref), len);
}

bool urdos_area_span_read(void *ctx, uint32_t offset, uint8_t *out, uint16_t len)
{
    const urdos_area_span *span = ctx;
    uint32_t rest;

    if (offset > span->size) {
        return false;
    }
    rest = span->size - offset;
    return (uint32_t)len <= rest && urdos_area_read(span->area, span->start + offset, out, len);
}
