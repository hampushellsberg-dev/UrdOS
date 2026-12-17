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
 * UrdOS tests: a card on a profile package, for a script to talk to.
 *
 * Usage: urdos-pkgcard <package>
 *
 * The package is installed by the card's own interpreter into a file system in memory, a seed for the card's random
 * numbers is put under its MF (as the image tool puts one), and the card is powered on it. Then each line of standard
 * input is a command APDU in hex; each answer is a line of hex on standard output, the data and the status word. A line
 * "installed: no" (and exit status 1) when the package is refused. tests/test_eap.py plays an EAP server through it.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "internal.h"
#include "urdos/card.h"
#include "urdos/package.h"
#include "urdos/random.h"

static uint8_t memory[1u << 20];

static bool memory_read(void *ctx, uint32_t at, uint8_t *into, size_t len)
{
    (void)ctx;
    if (at > sizeof(memory) || len > sizeof(memory) - at) {
        return false;
    }
    memcpy(into, &memory[at], len);
    return true;
}

static bool memory_write(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    (void)ctx;
    if (at > sizeof(memory) || len > sizeof(memory) - at) {
        return false;
    }
    memcpy(&memory[at], data, len);
    return true;
}

static int nibble(int c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

int main(int argc, char **argv)
{
    static uint8_t package[1u << 18];
    static urdos_install install;
    static urdos_card card;
    static const urdos_storage storage = { NULL, sizeof(memory), memory_read, memory_write, NULL, NULL, NULL, NULL, NULL };
    static char line[4096];
    urdos_fs empty;
    urdos_fs fs;
    urdos_object_info seed;
    uint8_t seed_value[URDOS_RANDOM_SEED_LEN];
    size_t size;
    FILE *file;

    if (argc != 2) {
        fprintf(stderr, "usage: urdos-pkgcard <package>\n");
        return 2;
    }
    file = fopen(argv[1], "rb");
    if (file == NULL) {
        fprintf(stderr, "urdos-pkgcard: cannot open %s\n", argv[1]);
        return 2;
    }
    size = fread(package, 1u, sizeof(package), file);
    fclose(file);
    if (urdos_fs_format(&empty, &storage, 512, 64, 64) != URDOS_FS_OK || urdos_fs_mount(&fs, &storage) != URDOS_FS_OK) {
        fprintf(stderr, "urdos-pkgcard: no file system\n");
        return 2;
    }
    urdos_install_begin_in_place(&install, &fs);
    (void)urdos_install_feed(&install, package, size);
    if (!urdos_install_finish(&install)) {
        printf("installed: no\n");
        return 1;
    }
    /* A seed of the test ranges' kind: a fixed pattern, so that the runs are the same every time. */
    for (size_t i = 0; i < sizeof(seed_value); i++) {
        seed_value[i] = (uint8_t)(0xA5u ^ (uint8_t)(7u * i));
    }
    memset(&seed, 0, sizeof(seed));
    seed.kind = URDOS_OBJECT_SEED;
    seed.owner = urdos_fs_mf(&fs);
    seed.size = URDOS_RANDOM_SEED_LEN;
    if (urdos_fs_object_create(&fs, &seed, seed_value) != URDOS_FS_OK) {
        fprintf(stderr, "urdos-pkgcard: no seed\n");
        return 2;
    }
    urdos_card_init(&card, &urdos_build_features, &fs);
    urdos_card_power_on(&card);
    printf("installed: yes\n");
    fflush(stdout);
    while (fgets(line, sizeof(line), stdin) != NULL) {
        uint8_t apdu[URDOS_COMMAND_MAX];
        uint8_t out[URDOS_RESPONSE_MAX + 2u];
        size_t n = 0;
        size_t out_len;
        int high = -1;

        for (const char *c = line; *c != '\0' && *c != '\n'; c++) {
            int v = nibble((unsigned char)*c);

            if (v < 0) {
                continue;
            }
            if (high < 0) {
                high = v;
            } else if (n < sizeof(apdu)) {
                apdu[n++] = (uint8_t)((high << 4) | v);
                high = -1;
            }
        }
        out_len = urdos_card_apdu(&card, apdu, n, out, sizeof(out));
        for (size_t i = 0; i < out_len; i++) {
            printf("%02X", out[i]);
        }
        printf("\n");
        fflush(stdout);
    }
    return 0;
}
