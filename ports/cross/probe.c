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
 * UrdOS: link probe for the MCU build. It references the card's entry points so that the
 * linker keeps exactly the core's code; tools/size_report.py reads the result against the budget.
 * It is never flashed and holds no board code.
 */
#include <stddef.h>
#include <stdint.h>

#include "urdos/card.h"
#include "urdos/applet_rt.h"
#include "urdos/package.h"
#include "urdos/store.h"
#ifdef URDOS_BOARD
#include "board.h"
#endif

static urdos_card card;
static urdos_fs fs;
volatile uint8_t probe_io[URDOS_COMMAND_MAX];
volatile size_t probe_len;

/*
 * A storage that stands for the flash store of a board: the card's files are not in RAM, so
 * no buffer for them is linked in. The addresses are never used; the probe is never run.
 */
static bool probe_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    const volatile uint8_t *flash = (const volatile uint8_t *)ctx;
    size_t i;

    for (i = 0u; i < len; i++) {
        out[i] = flash[at + i];
    }
    return true;
}

static bool probe_write(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    volatile uint8_t *flash = (volatile uint8_t *)ctx;
    size_t i;

    for (i = 0u; i < len; i++) {
        flash[at + i] = data[i];
    }
    return true;
}

static bool probe_erase(void *ctx, uint32_t at)
{
    volatile uint8_t *flash = (volatile uint8_t *)ctx;

    flash[at] = 0xFFu;
    return true;
}

/*
 * The store on a flash of the board's geometry, and the file system on the store. The map is
 * the port's: two numbers per logical page.
 */
#define PROBE_LOGICAL_PAGES 256u
#ifdef URDOS_BOARD
static const urdos_flash flash = { (void *)URDOS_BOARD_STORE_BASE, URDOS_BOARD_STORE_SIZE, URDOS_BOARD_FLASH_PAGE, URDOS_BOARD_FLASH_SECTOR,
                                   probe_read, probe_write, probe_erase, NULL, NULL };
static urdos_features board_features;
#else
static const urdos_flash flash = { (void *)0x00420000u, 0x00020000u, 256u, 256u, probe_read, probe_write, probe_erase, NULL, NULL };
#endif
static uint16_t store_map[2u * PROBE_LOGICAL_PAGES];
urdos_store store;
/* What reading one profile package takes: the size report counts it as the card's RAM. */
urdos_install install;

int main(void)
{
    uint8_t in[URDOS_COMMAND_MAX];
    uint8_t out[URDOS_RESPONSE_MAX + 2u];
    size_t i;
    size_t n;

    const urdos_storage *storage;

    /* Both ways into the store and into the file system are referenced, so that all of it is linked and measured. */
    if (urdos_store_mount(&store, &flash, store_map, PROBE_LOGICAL_PAGES) != URDOS_STORE_OK) {
        (void)urdos_store_format(&store, &flash, store_map, PROBE_LOGICAL_PAGES);
    }
    storage = urdos_store_storage(&store);
    (void)urdos_store_begin(&store);
    if (urdos_fs_mount(&fs, storage) != URDOS_FS_OK) {
        urdos_file_spec spec = { .kind = URDOS_FILE_MF, .parent = URDOS_NODE_NONE, .link = URDOS_NODE_NONE };
        urdos_pin_info pin = { .kind = URDOS_SECRET_PIN, .key_ref = 0x01u, .context = 0u, .tries_max = 3u, .tries_left = 3u };

        (void)urdos_fs_format(&fs, storage, 16u, 4u, 2u);
        (void)urdos_fs_create(&fs, &spec, NULL);
        (void)urdos_fs_pin_create(&fs, &pin);
    }
#ifdef URDOS_BOARD
    /* A board hands the card its own electrical facts; the capabilities stay the build's. */
    board_features = urdos_board_features(&urdos_build_features);
    urdos_card_init(&card, &board_features, &fs);
#else
    urdos_card_init(&card, &urdos_build_features, &fs);
#endif
    urdos_card_power_on(&card);
    n = urdos_card_atr(&card, out, sizeof(out));
    for (i = 0u; i < sizeof(in); i++) {
        in[i] = probe_io[i];
    }
    n += urdos_card_apdu(&card, in, probe_len, out, sizeof(out));
    /* A profile package through the interpreter, so that all of it is linked and measured. */
    urdos_install_begin(&install, &fs);
    (void)urdos_install_feed(&install, in, probe_len);
    (void)urdos_install_finish(&install);
    n += urdos_install_response(&install, out, sizeof(out));
    /* The applet runtime's code (urdos/applet_rt.h urdos_applet_rt_probe): none in a build without it. */
    n += urdos_applet_rt_probe(&card, in, probe_len);
    if (!urdos_store_commit(&store)) {
        urdos_store_abort(&store);
    }
    urdos_card_reset(&card);
    urdos_card_power_off(&card);
    for (i = 0u; i < n && i < sizeof(out); i++) {
        probe_io[i] = out[i];
    }
    return (int)n;
}
