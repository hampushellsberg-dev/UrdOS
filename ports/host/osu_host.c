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

/* UrdOS on the workstation: the eUICC OS Update's region in a file (ports/host/osu_host.h). */
#include <string.h>

#include "osu_host.h"

/*
 * The keys this boot code trusts: the Pico 2's own constants (TEST KEYS ONLY, index 0 the public point of the tests' first
 * private scalar), so that an image signed for the board's tests is signed for the workstation's too but for its target.
 */
#include "../pico2/osboot_keys.h"

static bool to_file(host_osu *osu, uint32_t at, size_t len)
{
    return fseek(osu->file, (long)at, SEEK_SET) == 0 && fwrite(&osu->bytes[at], 1u, len, osu->file) == len && fflush(osu->file) == 0;
}

static bool region_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    host_osu *osu = ctx;

    if (at > HOST_OSU_REGION_SIZE || len > HOST_OSU_REGION_SIZE - at) {
        return false;
    }
    memcpy(out, &osu->bytes[at], len);
    return true;
}

static bool region_program(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    host_osu *osu = ctx;
    size_t i;

    if (at % HOST_OSU_PAGE != 0u || len != HOST_OSU_PAGE || at > HOST_OSU_REGION_SIZE - HOST_OSU_PAGE) {
        return false;
    }
    /* As on the chip: a page is programmed once between erases, and a program only clears bits. */
    for (i = 0u; i < len; i++) {
        if (osu->bytes[at + i] != 0xFFu) {
            return false;
        }
    }
    memcpy(&osu->bytes[at], data, len);
    return to_file(osu, at, len);
}

static bool region_erase(void *ctx, uint32_t at)
{
    host_osu *osu = ctx;

    if (at % HOST_OSU_SECTOR != 0u || at >= HOST_OSU_REGION_SIZE) {
        return false;
    }
    memset(&osu->bytes[at], 0xFF, HOST_OSU_SECTOR);
    return to_file(osu, at, HOST_OSU_SECTOR);
}

int host_osu_open(host_osu *osu, const char *path, const urdos_flash *store, const urdos_flash *lifecycle)
{
    long size;

    memset(osu, 0, sizeof(*osu));
    osu->file = fopen(path, "r+b");
    if (osu->file == NULL) {
        fprintf(stderr, "urdos-host: cannot open the firmware region %s\n", path);
        return -1;
    }
    if (fseek(osu->file, 0L, SEEK_END) != 0 || (size = ftell(osu->file)) != (long)HOST_OSU_REGION_SIZE || fseek(osu->file, 0L, SEEK_SET) != 0 ||
        fread(osu->bytes, 1u, HOST_OSU_REGION_SIZE, osu->file) != HOST_OSU_REGION_SIZE) {
        fprintf(stderr, "urdos-host: %s is no firmware region (%lu octets, the Pico 2's region)\n", path, (unsigned long)HOST_OSU_REGION_SIZE);
        host_osu_close(osu);
        return -1;
    }
    osu->api.ctx = osu;
    osu->api.size = HOST_OSU_REGION_SIZE;
    osu->api.program_unit = HOST_OSU_PAGE;
    osu->api.erase_unit = HOST_OSU_SECTOR;
    osu->api.read = region_read;
    osu->api.program = region_program;
    osu->api.erase = region_erase;
    osu->medium.flash = &osu->api;
    osu->medium.slot_at[0] = HOST_OSU_SLOT_0;
    osu->medium.slot_at[1] = HOST_OSU_SLOT_1;
    osu->medium.slot_size = HOST_OSU_SLOT_SIZE;
    osu->medium.payload_at = HOST_OSU_PAYLOAD_AT;
    osu->medium.record_at[0] = HOST_OSU_RECORD_0;
    osu->medium.record_at[1] = HOST_OSU_RECORD_1;
    osu->medium.carry_at = HOST_OSU_CARRY_AT;
    osu->medium.carry_size = HOST_OSU_CARRY_SIZE;
    osu->medium.store = store;
    osu->medium.trust.keys = OSBOOT_KEYS;
    osu->medium.trust.key_count = URDOS_OSU_KEYS_MAX;
    osu->medium.trust.target = URDOS_OSU_TARGET_WORKSTATION;
    osu->medium.trust.roots = OSBOOT_ROOT_KEYS;
#if OSBOOT_HYBRID
    /* ECDSA and ML-DSA both (format 2), the port's verification (osboot_keys_pq.h). */
    osu->medium.trust.pq = OSBOOT_PQ_KEYS;
    osu->medium.trust.verify = urdos_mldsa_verify;
    osu->medium.trust.root_public = OSBOOT_ROOT_ML;
#endif
    /* The store file's life-cycle unit, which a terminate marks (NULL for a file made without one). */
    osu->medium.lifecycle = lifecycle;
    if (!urdos_osu_medium_valid(&osu->medium)) {
        fprintf(stderr, "urdos-host: the firmware region's layout is refused\n");
        host_osu_close(osu);
        return -1;
    }
    osu->boot = urdos_osu_boot(&osu->medium, osu->unit, sizeof(osu->unit));
    if (osu->boot.terminated) {
        fprintf(stderr, "urdos-host: the firmware region %s is TERMINATED: nothing runs\n", path);
        host_osu_close(osu);
        return -1;
    }
    if (osu->boot.answer != URDOS_OSU_BOOT_RUN) {
        fprintf(stderr, "urdos-host: no image of %s passes the boot code's check: nothing runs\n", path);
        host_osu_close(osu);
        return -1;
    }
    osu->place.medium = &osu->medium;
    return 0;
}

void host_osu_close(host_osu *osu)
{
    if (osu->file != NULL) {
        (void)fclose(osu->file);
        osu->file = NULL;
    }
}
