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
 * UrdOS: the card's Smartcard Web Server store (urdos/scws.h): the records of every profile's SCWS in one file
 * of the platform's file system, read and written at offsets (urdos_platform_file_*), and the SCWS of the
 * enabled profile (OMA SCWS V1.2.1 says nothing of a card with several profiles: one SCWS per profile, R6).
 */
#include "urdos/scws.h"

#include "internal.h"
#include "urdos/platform.h"

/* The platform's register names the file. */
_Static_assert(URDOS_SCWS_FILE == URDOS_PLATFORM_FILE_SCWS, "the SCWS store is the register's module file");

static bool f_read(void *context, uint32_t at, uint8_t *out, size_t len)
{
    return urdos_platform_file_read(context, URDOS_SCWS_FILE, at, out, len);
}

static bool f_write(void *context, uint32_t at, const uint8_t *data, size_t len)
{
    return urdos_platform_file_write(context, URDOS_SCWS_FILE, at, data, len) == URDOS_PLATFORM_OK;
}

static uint32_t f_size(void *context)
{
    uint32_t size = 0u;
    return urdos_platform_file_size(context, URDOS_SCWS_FILE, &size) ? size : 0u;
}

static bool f_resize(void *context, uint32_t size)
{
    return urdos_platform_file_resize(context, URDOS_SCWS_FILE, size) == URDOS_PLATFORM_OK;
}

bool urdos_scws_card_read(struct urdos_card *card, urdos_scws *s, urdos_scws_store *store)
{
    uint16_t slot = 0u;
    bool enabled = false;
    if (card->platform == NULL || !urdos_platform_current(card->platform, &slot, &enabled) || !enabled || slot > 0xFFu) {
        return false;
    }
    store->context = card->platform;
    store->read = f_read;
    store->write = f_write;
    store->size = f_size;
    store->resize = f_resize;
    s->store = store;
    s->slot = (uint8_t)slot;
    s->share = URDOS_SCWS_SHARE_DEFAULT;
    return true;
}

bool urdos_scws_card(struct urdos_card *card, urdos_scws *s, urdos_scws_store *store)
{
    return urdos_scws_card_read(card, s, store) && urdos_scws_init(store);
}
