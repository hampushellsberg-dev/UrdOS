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

#define _GNU_SOURCE
/* UrdOS tests: the flash file of the workstation port keeps the rules of the chip and reaches its file. */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "check.h"
#include "flash.h"
#include "urdos/lifecycle.h"

static host_flash flash;
static host_flash again;

/* The first place of `word` in the file's header, NULL for none. */
static uint8_t *in_header(uint8_t *whole, const char *word)
{
    size_t len = strlen(word);
    size_t at;

    for (at = 0u; at + len <= HOST_FLASH_HEADER; at++) {
        if (memcmp(&whole[at], word, len) == 0) {
            return &whole[at];
        }
    }
    return NULL;
}

void test_host_flash(void)
{
#ifdef _WIN32
    char path[] = "urdos-flash-XXXXXX";
#else
    char path[] = "/tmp/urdos-flash-XXXXXX";
#endif
    uint8_t page[256];
    uint8_t back[256];
    int fd = mkstemp(path);

    CHECK(fd >= 0);
    if (fd < 0) {
        return;
    }
    close(fd);
    /* A geometry the store does not take, and one too large for the port. */
    CHECK_EQ_U((unsigned)(host_flash_create(&flash, path, 16u, 64u, 64u, false) != 0), 1);
    CHECK_EQ_U((unsigned)(host_flash_create(&flash, path, 256u, 4096u, 1024u, false) != 0), 1);
    CHECK_EQ_U((unsigned)(host_flash_create(&flash, path, 256u, 4096u, 8u, false) != 0), 0);
    CHECK_EQ_U(flash.api.size, 8u * 4096u);
    CHECK_EQ_U(flash.logical_pages, urdos_store_max_logical_pages(&flash.api));
    CHECK(flash.store.mounted);
    CHECK_EQ_U(flash.erases, 8);
    CHECK_EQ_U(flash.programs, 1);

    /* A blank page takes a program; the same page does not take a second one; an erase makes it blank again. */
    memset(page, 0x5A, sizeof(page));
    CHECK(flash.api.program(flash.api.ctx, 4096u, page, sizeof(page)));
    CHECK(flash.api.read(flash.api.ctx, 4096u, back, sizeof(back)));
    CHECK(memcmp(page, back, sizeof(page)) == 0);
    memset(page, 0x00, sizeof(page));
    CHECK(!flash.api.program(flash.api.ctx, 4096u, page, sizeof(page)));
    CHECK(flash.api.read(flash.api.ctx, 4096u, back, sizeof(back)));
    CHECK_EQ_U(back[0], 0x5A);
    CHECK(!flash.api.program(flash.api.ctx, 4096u + 1u, page, sizeof(page)));        /* not at a page */
    CHECK(!flash.api.program(flash.api.ctx, 8192u, page, 100u));                      /* not a whole page */
    CHECK(!flash.api.program(flash.api.ctx, flash.api.size, page, sizeof(page)));     /* past the end */
    CHECK(!flash.api.erase(flash.api.ctx, 4096u + 256u));                             /* not at an erase unit */
    CHECK(!flash.api.erase(flash.api.ctx, flash.api.size));
    CHECK(!flash.api.read(flash.api.ctx, flash.api.size - 1u, back, 2u));
    CHECK(flash.api.erase(flash.api.ctx, 4096u));
    CHECK(flash.api.read(flash.api.ctx, 4096u, back, sizeof(back)));
    CHECK_EQ_U(back[0], 0xFF);
    CHECK_EQ_U(back[255], 0xFF);

    /* What was written through the store is in the file: a second handle on the same file reads it. */
    CHECK(urdos_store_write(&flash.store, 10u, (const uint8_t *)"in the file", 11u));
    /* Ciphered: the file holds the words nowhere as they were written. */
    {
        FILE *f = fopen(path, "rb");
        static uint8_t whole[8u * 4096u];
        size_t got = 0u;
        size_t i;
        bool seen = false;

        CHECK(f != NULL);
        if (f != NULL) {
            got = fread(whole, 1u, sizeof(whole), f);
            fclose(f);
        }
        CHECK(got > 0u);
        for (i = 0u; i + 11u <= got; i++) {
            seen = seen || memcmp(&whole[i], "in the file", 11u) == 0;
        }
        CHECK(!seen);
    }
    CHECK_EQ_U((unsigned)(host_flash_open(&again, path) != 0), 0);
    CHECK_EQ_U(again.api.program_unit, 256);
    CHECK_EQ_U(again.api.erase_unit, 4096);
    CHECK_EQ_U(again.logical_pages, flash.logical_pages);
    memset(back, 0, sizeof(back));
    CHECK(urdos_store_read(&again.store, 10u, back, 11u));
    CHECK(memcmp(back, "in the file", 11) == 0);
    host_flash_close(&again);
    host_flash_close(&flash);

    /*
     * A store for the board, in clear (urdos-mkimage --flash <geometry>:clear): the header says so, the file holds the
     * words as they were written, a second handle reads them; and the same file read as a ciphered one is not that store.
     */
    CHECK_EQ_U((unsigned)(host_flash_create(&flash, path, 256u, 4096u, 8u, true) != 0), 0);
    CHECK(flash.api.cipher == NULL);
    CHECK(urdos_store_write(&flash.store, 10u, (const uint8_t *)"in the file", 11u));
    {
        FILE *f = fopen(path, "r+b");
        static uint8_t whole[HOST_FLASH_HEADER + 8u * 4096u];
        size_t got = 0u;
        size_t i;
        bool seen = false;

        CHECK(f != NULL);
        if (f != NULL) {
            got = fread(whole, 1u, sizeof(whole), f);
        }
        CHECK(got > HOST_FLASH_HEADER && in_header(whole, " clear") != NULL);
        for (i = HOST_FLASH_HEADER; i + 11u <= got; i++) {
            seen = seen || memcmp(&whole[i], "in the file", 11u) == 0;
        }
        CHECK(seen);
        CHECK_EQ_U((unsigned)(host_flash_open(&again, path) != 0), 0);
        CHECK(again.api.cipher == NULL);
        memset(back, 0, sizeof(back));
        CHECK(urdos_store_read(&again.store, 10u, back, 11u) && memcmp(back, "in the file", 11) == 0);
        host_flash_close(&again);
        if (f != NULL) {
            uint8_t *mark = in_header(whole, " clear");

            if (mark != NULL) {
                memset(mark, ' ', 6u);
                CHECK(fseek(f, 0L, SEEK_SET) == 0 && fwrite(whole, 1u, HOST_FLASH_HEADER, f) == HOST_FLASH_HEADER);
            }
            fclose(f);
        }
        memset(back, 0, sizeof(back));
        CHECK(host_flash_open(&again, path) != 0 || !urdos_store_read(&again.store, 10u, back, 11u) || memcmp(back, "in the file", 11) != 0);
        host_flash_close(&again);
    }
    host_flash_close(&flash);

    /*
     * A file made now carries the life-cycle unit after the store, erased; a file made before it (the unit
     * cut off) opens without one; a unit that says TERMINATED opens with no store started, and stays so.
     */
    CHECK_EQ_U((unsigned)(host_flash_create(&flash, path, 256u, 4096u, 8u, false) != 0), 0);
    CHECK(flash.has_lc && !flash.terminated && !urdos_lc_terminated(&flash.lc_api));
    host_flash_close(&flash);
    CHECK_EQ_U((unsigned)(host_flash_open(&again, path) != 0), 0);
    CHECK(again.has_lc && !again.terminated);
    CHECK(urdos_lc_terminate(&again.lc_api));
    host_flash_close(&again);
    CHECK_EQ_U((unsigned)(host_flash_open(&again, path) != 0), 0);
    CHECK(again.has_lc && again.terminated && urdos_lc_terminated(&again.lc_api));
    /* The wipe reaches the file: the store's bytes all erased there, the record in the unit. */
    CHECK(urdos_lc_wipe(&again.lc_api, &again.api));
    host_flash_close(&again);
    {
        static uint8_t whole[HOST_FLASH_HEADER + 9u * 4096u];
        FILE *f = fopen(path, "rb");
        size_t got = (f != NULL) ? fread(whole, 1u, sizeof(whole), f) : 0u;
        size_t i;
        bool erased = true;

        if (f != NULL) {
            fclose(f);
        }
        CHECK_EQ_U(got, sizeof(whole));
        for (i = HOST_FLASH_HEADER; i < HOST_FLASH_HEADER + 8u * 4096u; i++) {
            erased = erased && whole[i] == 0xFFu;
        }
        CHECK(erased);
    }
    CHECK_EQ_U((unsigned)(host_flash_open(&again, path) != 0), 0);
    CHECK(again.terminated && urdos_lc_wiped(&again.lc_api));
    host_flash_close(&again);
    CHECK_EQ_U((unsigned)(host_flash_create(&flash, path, 256u, 4096u, 8u, false) != 0), 0);
    host_flash_close(&flash);
    CHECK_EQ_U((unsigned)(truncate(path, (off_t)(HOST_FLASH_HEADER + 8u * 4096u)) != 0), 0);
    CHECK_EQ_U((unsigned)(host_flash_open(&again, path) != 0), 0);
    CHECK(!again.has_lc && !again.terminated);
    host_flash_close(&again);

    /* A file that is cut short, and one that is no flash file. */
    CHECK_EQ_U((unsigned)(truncate(path, 4096) != 0), 0);
    CHECK_EQ_U((unsigned)(host_flash_open(&again, path) != 0), 1);
    host_flash_close(&again);
    CHECK_EQ_U((unsigned)(truncate(path, 0) != 0), 0);
    CHECK_EQ_U((unsigned)(host_flash_open(&again, path) != 0), 1);
    host_flash_close(&again);
    (void)unlink(path);
    CHECK_EQ_U((unsigned)(host_flash_open(&again, path) != 0), 1);
}
