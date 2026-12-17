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
 * UrdOS: the one transaction of a storage, and who owns it.
 *
 * What is written between begin and commit is there after a power cut whole or not at all. The transaction belongs to
 * whoever holds the storage, not to a file system on it: a command begins it once and commits it once, with a
 * checkpoint in between where the card needs one (a PIN attempt is counted before the value is compared), and an
 * installation is one. After an abort, and after a commit that did not hold, the storage is as it was at the begin,
 * so the owner reads again what it keeps in RAM.
 *
 * urdos_tx_single makes the transaction for a storage that holds one file system. The platform's
 * file system, the page tables and the profiles on their slices write into the same transaction.
 */
#ifndef URDOS_TX_H
#define URDOS_TX_H

#include <stdbool.h>

#include "urdos/fs.h"

typedef struct urdos_tx {
    /* The storage. NULL, or one without transactions (a plain buffer): every call succeeds and nothing is undone. */
    const urdos_storage *storage;
    /* What the owner holds in RAM, read again from the storage. */
    bool (*reload)(void *owner);
    void *owner;
    /* Between a begin that was taken and the commit or abort after it. */
    bool open;
    /*
     * A write into the open transaction was refused by a layer the storage does not see (a slice whose owner had no
     * page, or could not keep the table's entry): what was written before it cannot stand alone, so the commit undoes
     * all of it and says no.
     */
    bool lost;
} urdos_tx;

void urdos_tx_init(urdos_tx *tx, const urdos_storage *storage, bool (*reload)(void *owner), void *owner);
/* The transaction of the storage that holds this one file system; what is read again is its mount. */
void urdos_tx_single(urdos_tx *tx, urdos_fs *fs);
/*
 * The transaction what is written to this file system belongs to: its owner's, when its storage names one (a slice),
 * and else `own`, made for the file system's storage, at the first call and again when it is mounted elsewhere.
 */
urdos_tx *urdos_tx_of(urdos_tx *own, urdos_fs *fs);

/* One at a time: false while one is open, and when the storage does not open one. */
bool urdos_tx_begin(urdos_tx *tx);
/* False when none is open, when it was lost (then it is undone), and when the storage does not keep it (it has undone it). */
bool urdos_tx_commit(urdos_tx *tx);
/* What is written so far is on the storage when this is true, and the transaction goes on. */
bool urdos_tx_checkpoint(urdos_tx *tx);
/* Nothing when none is open. */
void urdos_tx_abort(urdos_tx *tx);
/* The open transaction cannot be kept any more (see `lost`). */
void urdos_tx_doom(urdos_tx *tx);

#endif
