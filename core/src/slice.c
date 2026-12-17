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

/* UrdOS: a slice of a storage (urdos/slice.h). */
#include <string.h>

#include "urdos/slice.h"
#include "urdos/wipe.h"

static bool inside(const urdos_slice *slice, uint32_t at, size_t len)
{
    return at <= slice->storage.size && len <= slice->storage.size - at;
}

static bool all_ff(const uint8_t *data, size_t len)
{
    while (len > 0u) {
        if (data[--len] != 0xFFu) {
            return false;
        }
    }
    return true;
}

static bool slice_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    const urdos_slice *slice = ctx;
    const urdos_storage *below = slice->tx->storage;
    uint32_t unit = slice->unit;

    if (!inside(slice, at, len)) {
        return false;
    }
    while (len > 0u) {
        uint32_t off = at % unit;
        size_t n = (unit - off < len) ? unit - off : len;
        uint16_t page = slice->pages[at / unit];

        if (page == URDOS_SLICE_HOLE) {
            memset(out, 0xFF, n);
        } else if (!below->read(below->ctx, (uint32_t)page * unit + off, out, n)) {
            return false;
        }
        at += (uint32_t)n;
        out += n;
        len -= n;
    }
    return true;
}

/* A page for a hole: the whole unit 'FF' but for what is written now, because the page holds what its last owner left. */
static bool first_write(urdos_slice *slice, uint16_t index, uint32_t off, const uint8_t *data, size_t n)
{
    const urdos_storage *below = slice->tx->storage;
    uint8_t whole[URDOS_SLICE_UNIT_MAX];
    uint16_t page;
    bool ok;

    if (slice->alloc == NULL || !slice->alloc(slice->owner, &page)) {
        return false;
    }
    slice->pages[index] = page;
    if (slice->keep != NULL && !slice->keep(slice->owner, index, page)) {
        slice->pages[index] = URDOS_SLICE_HOLE;
        return false;
    }
    memset(whole, 0xFF, slice->unit);
    memcpy(&whole[off], data, n);
    ok = below->write(below->ctx, (uint32_t)page * slice->unit, whole, slice->unit);
    /* The unit may be a key's. */
    urdos_wipe(whole, sizeof(whole));
    return ok;
}

static bool slice_write(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    urdos_slice *slice = ctx;
    const urdos_storage *below = slice->tx->storage;
    uint32_t unit = slice->unit;

    /* Nothing is written outside the owner's transaction: it could not be undone with the rest. */
    if (!inside(slice, at, len) || below->write == NULL || !slice->tx->open) {
        return false;
    }
    while (len > 0u) {
        uint32_t off = at % unit;
        size_t n = (unit - off < len) ? unit - off : len;
        uint16_t index = (uint16_t)(at / unit);

        if (slice->pages[index] == URDOS_SLICE_HOLE) {
            /* 'FF' over a hole is what it reads as already. */
            if (!all_ff(data, n) && !first_write(slice, index, off, data, n)) {
                /* What this write and the ones before it left cannot stand alone: the transaction is not kept. */
                urdos_tx_doom(slice->tx);
                return false;
            }
        } else if (!below->write(below->ctx, (uint32_t)slice->pages[index] * unit + off, data, n)) {
            urdos_tx_doom(slice->tx);
            return false;
        }
        at += (uint32_t)n;
        data += n;
        len -= n;
    }
    return true;
}

/* A slice begins and commits nothing: the transaction is its owner's, and who asks here is not told "stored". */
static bool refused(void *ctx)
{
    (void)ctx;
    return false;
}

static void nothing(void *ctx)
{
    (void)ctx;
}

bool urdos_slice_init(urdos_slice *slice, urdos_tx *tx, uint32_t unit, uint16_t *pages, uint16_t count,
                      urdos_slice_alloc alloc, urdos_slice_keep keep, void *owner)
{
    uint16_t i;
    uint16_t j;

    if (tx == NULL || tx->storage == NULL) {
        return false;
    }
    for (i = 0u; i < count; i++) {
        if (pages[i] == URDOS_SLICE_HOLE) {
            continue;
        }
        if (((uint32_t)pages[i] + 1u) * unit > tx->storage->size) {
            return false;
        }
        for (j = 0u; j < i; j++) {
            if (pages[j] == pages[i]) {
                return false;
            }
        }
    }
    return urdos_slice_attach(slice, tx, unit, pages, count, alloc, keep, owner);
}

static bool slice_room(void *ctx, uint32_t octets)
{
    urdos_slice *slice = ctx;

    return slice->room == NULL || slice->room(slice->owner, slice, octets);
}

bool urdos_slice_attach(urdos_slice *slice, urdos_tx *tx, uint32_t unit, uint16_t *pages, uint16_t count,
                        urdos_slice_alloc alloc, urdos_slice_keep keep, void *owner)
{
    if (tx == NULL || tx->storage == NULL || unit == 0u || unit > URDOS_SLICE_UNIT_MAX) {
        return false;
    }
    slice->tx = tx;
    slice->unit = unit;
    slice->pages = pages;
    slice->count = count;
    slice->alloc = alloc;
    slice->keep = keep;
    slice->owner = owner;
    slice->storage.ctx = slice;
    slice->storage.size = (uint32_t)count * unit;
    slice->storage.read = slice_read;
    slice->storage.write = (tx->storage->write != NULL) ? slice_write : NULL;
    slice->storage.begin = refused;
    slice->storage.commit = refused;
    slice->storage.abort = nothing;
    slice->storage.tx = tx;
    slice->storage.room = slice_room;
    slice->room = NULL;
    return true;
}

static bool give_back(urdos_slice *slice, uint32_t first)
{
    uint32_t i;

    if (!slice->tx->open) {
        return false;
    }
    for (i = first; i < slice->count; i++) {
        if (slice->pages[i] != URDOS_SLICE_HOLE) {
            slice->pages[i] = URDOS_SLICE_HOLE;
            if (slice->keep != NULL && !slice->keep(slice->owner, (uint16_t)i, URDOS_SLICE_HOLE)) {
                /* The table in RAM is ahead of the one kept. */
                urdos_tx_doom(slice->tx);
                return false;
            }
        }
    }
    return true;
}

bool urdos_slice_release(urdos_slice *slice)
{
    return give_back(slice, 0u);
}

bool urdos_slice_trim(urdos_slice *slice, uint32_t end)
{
    return give_back(slice, (end + slice->unit - 1u) / slice->unit);
}

uint16_t urdos_slice_holes(const urdos_slice *slice, uint32_t from, uint32_t to)
{
    uint32_t i;
    uint16_t n = 0u;

    for (i = from / slice->unit; i < slice->count && i * slice->unit < to; i++) {
        n = (uint16_t)(n + ((slice->pages[i] == URDOS_SLICE_HOLE) ? 1u : 0u));
    }
    return n;
}

uint16_t urdos_slice_taken(const urdos_slice *slice)
{
    uint16_t i;
    uint16_t n = 0u;

    for (i = 0u; i < slice->count; i++) {
        n = (uint16_t)(n + ((slice->pages[i] != URDOS_SLICE_HOLE) ? 1u : 0u));
    }
    return n;
}
