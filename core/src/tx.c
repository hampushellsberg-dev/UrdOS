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

/* UrdOS: the one transaction of a storage (urdos/tx.h). */
#include <stddef.h>

#include "urdos/tx.h"

void urdos_tx_init(urdos_tx *tx, const urdos_storage *storage, bool (*reload)(void *owner), void *owner)
{
    tx->storage = storage;
    tx->reload = reload;
    tx->owner = owner;
    tx->open = false;
    tx->lost = false;
}

static bool mount_again(void *owner)
{
    urdos_fs *fs = owner;

    return fs->storage != NULL && urdos_fs_mount(fs, fs->storage) == URDOS_FS_OK;
}

void urdos_tx_single(urdos_tx *tx, urdos_fs *fs)
{
    urdos_tx_init(tx, fs->storage, mount_again, fs);
}

urdos_tx *urdos_tx_of(urdos_tx *own, urdos_fs *fs)
{
    if (fs->storage != NULL && fs->storage->tx != NULL) {
        return fs->storage->tx;
    }
    if (own->storage != fs->storage || own->owner != fs) {
        urdos_tx_single(own, fs);
    }
    return own;
}

bool urdos_tx_begin(urdos_tx *tx)
{
    const urdos_storage *s = tx->storage;

    /* One at a time, whatever the storage: a second begin inside a command would make its commit the command's. */
    if (tx->open) {
        return false;
    }
    if (s != NULL && s->begin != NULL && !s->begin(s->ctx)) {
        return false;
    }
    tx->open = true;
    tx->lost = false;
    return true;
}

void urdos_tx_doom(urdos_tx *tx)
{
    if (tx->open) {
        tx->lost = true;
    }
}

static void undo(urdos_tx *tx)
{
    const urdos_storage *s = tx->storage;

    tx->open = false;
    tx->lost = false;
    if (s == NULL || s->abort == NULL) {
        return;
    }
    s->abort(s->ctx);
    if (tx->reload != NULL) {
        (void)tx->reload(tx->owner);
    }
}

bool urdos_tx_commit(urdos_tx *tx)
{
    const urdos_storage *s = tx->storage;

    if (!tx->open) {
        return false;
    }
    if (tx->lost) {
        /* Part of it was refused on the way: none of it is kept. */
        undo(tx);
        if ((s == NULL || s->abort == NULL) && tx->reload != NULL) {
            /* A storage that undoes nothing: the owner still reads again what it changed in RAM for the refused part. */
            (void)tx->reload(tx->owner);
        }
        return false;
    }
    tx->open = false;
    if (s == NULL || s->commit == NULL) {
        return true;
    }
    if (s->commit(s->ctx)) {
        return true;
    }
    /* The storage has undone the transaction. */
    if (tx->reload != NULL) {
        (void)tx->reload(tx->owner);
    }
    return false;
}

bool urdos_tx_checkpoint(urdos_tx *tx)
{
    return urdos_tx_commit(tx) && urdos_tx_begin(tx);
}

void urdos_tx_abort(urdos_tx *tx)
{
    if (!tx->open) {
        return;
    }
    undo(tx);
}
