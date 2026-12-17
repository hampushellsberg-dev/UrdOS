/* SPDX-License-Identifier: GPL-3.0-or-later OR Apache-2.0
 * -----------------------------------------------------------------------------
 * This file is offered under either of two licences, at your choice,
 * as the SPDX line above says. UrdOS carries the full text of each: the
 * one in its LICENSE file, the other in the LICENSES folder. Each gives
 * its terms in full.
 *
 * It is one of UrdOS's interface headers that the applet runtime VefrRT
 * builds against. UrdOS's NOTICE file lists them under its interface
 * headers notice.
 *
 * The projects:
 * UrdOS: https://github.com/hampushellsberg-dev/UrdOS
 * VefrRT: https://github.com/hampushellsberg-dev/VefrRT
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */

/*
 * UrdOS: a slice of a storage.
 *
 * One storage holds several file systems: the platform's own and one for each profile. Each has a slice: a storage of
 * its own size whose units are mapped to units of the storage below ("pages": on the flash store its logical pages), a
 * table entry of two octets a unit. A unit has no page until it is written with something other than 'FF': a hole reads
 * as 'FF', which is what a wipe writes and what storage never written holds, so room that was given and not filled
 * costs nothing. The first such write takes a page from the owner and writes the unit whole, because a page holds what
 * its last owner left. Pages are given back with the slice, or above the content's end after a compaction, and can be
 * taken again in the same transaction.
 *
 * A slice has no transaction of its own. The one transaction is the owner's (urdos/tx.h); a write outside it is
 * refused, and so is whoever asks a slice to begin or commit one: a caller is never told "stored" by a layer that
 * stores nothing.
 *
 * The table is the owner's to keep: the slice changes it in RAM and tells the owner each change (keep), which writes it
 * where it lives (a file of the platform's; for the platform's own slice the storage's first units) inside the same
 * transaction. After an abort the owner reads the tables again.
 */
#ifndef URDOS_SLICE_H
#define URDOS_SLICE_H

#include <stdbool.h>
#include <stdint.h>

#include "urdos/fs.h"
#include "urdos/tx.h"

/* A unit that has no page. As the two octets of a table entry it is what storage never written holds. */
#define URDOS_SLICE_HOLE 0xFFFFu
/* The largest unit: a logical page of the flash store is at most this (URDOS_STORE_PAGE_MAX less its header). */
#define URDOS_SLICE_UNIT_MAX 256u

/* A page nobody has, for a unit of this slice; false when the storage is full. */
typedef bool (*urdos_slice_alloc)(void *owner, uint16_t *page);
/* The table's entry for `unit` is `page` (URDOS_SLICE_HOLE: given back) from here on; false when it cannot be kept. */
typedef bool (*urdos_slice_keep)(void *owner, uint16_t unit, uint16_t page);

typedef struct urdos_slice {
    /* What a file system is mounted on. */
    urdos_storage storage;
    urdos_tx *tx;
    /* Octets a unit; the storage below is addressed in units of this size. */
    uint32_t unit;
    /* The table, `count` entries, the owner's memory. */
    uint16_t *pages;
    uint16_t count;
    urdos_slice_alloc alloc;
    urdos_slice_keep keep;
    void *owner;
    /* Whether the owner can promise `octets` more of content to what is mounted here; NULL for always. Set by the owner after the attach. */
    bool (*room)(void *owner, struct urdos_slice *slice, uint32_t octets);
} urdos_slice;

/*
 * A slice of `count` units over the storage of `tx`, with the table as the owner read it. False for a unit size the
 * slice does not take, a page outside the storage, or a page named twice.
 */
bool urdos_slice_init(urdos_slice *slice, urdos_tx *tx, uint32_t unit, uint16_t *pages, uint16_t count,
                      urdos_slice_alloc alloc, urdos_slice_keep keep, void *owner);
/*
 * The same for an owner that has checked the table itself (the platform does it with its bitmap of pages, in one pass
 * over all its tables, where the check above compares every entry with every other). False for a unit size alone.
 */
bool urdos_slice_attach(urdos_slice *slice, urdos_tx *tx, uint32_t unit, uint16_t *pages, uint16_t count,
                        urdos_slice_alloc alloc, urdos_slice_keep keep, void *owner);
/* Every page given back: the table's entries are holes again. Inside the transaction. */
bool urdos_slice_release(urdos_slice *slice);
/* The pages of every unit wholly at or above `end` given back: the content below it stays. Inside the transaction. */
bool urdos_slice_trim(urdos_slice *slice, uint32_t end);
/* The holes among the units that hold [from, to): what the slice was promised there and has not taken yet. */
uint16_t urdos_slice_holes(const urdos_slice *slice, uint32_t from, uint32_t to);
/* The units that have a page. */
uint16_t urdos_slice_taken(const urdos_slice *slice);

#endif
