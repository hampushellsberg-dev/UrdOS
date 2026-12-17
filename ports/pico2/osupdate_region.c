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
 * UrdOS on the Pico 2: the firmware region of an OS update build on the board's flash (osboot.h), for the boot code and
 * for the running card's loader, and the store for a deletion's wipe and a factory reset. Offsets from the flash's start; a read through the XIP window, a program or an erase
 * through the SDK with the interrupts off, as main.c writes the store.
 */
#include <string.h>

#include "hardware/flash.h"
#include "hardware/structs/qmi.h"
#include "pico/flash.h"

#include "osboot.h"
#include "osboot_keys.h"

typedef struct {
    uint32_t offset;
    const uint8_t *data;
    size_t len;
} region_job;

/* The boot code's sectors and everything past the second slot are no part of the region: nothing writes there. */
static bool inside(uint32_t at, size_t len)
{
    return at >= OSBOOT_SIZE && at <= OSBOOT_REGION_END && len <= OSBOOT_REGION_END - at;
}

static bool region_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    (void)ctx;
    if (at > OSBOOT_REGION_END || len > OSBOOT_REGION_END - at) {
        return false;
    }
    memcpy(out, (const uint8_t *)(PICO2_FLASH_BASE + at), len);
    return true;
}

static void program_job(void *param)
{
    const region_job *job = param;

    flash_range_program(job->offset, job->data, job->len);
}

static void erase_job(void *param)
{
    const region_job *job = param;

    flash_range_erase(job->offset, job->len);
}

static bool region_program(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    region_job job = { at, data, len };

    (void)ctx;
    if (at % PICO2_FLASH_PAGE != 0u || len != PICO2_FLASH_PAGE || !inside(at, len)) {
        return false;
    }
    return flash_safe_execute(program_job, &job, 100u) == PICO_OK;
}

static bool region_erase(void *ctx, uint32_t at)
{
    region_job job = { at, NULL, PICO2_FLASH_SECTOR };

    (void)ctx;
    if (at % PICO2_FLASH_SECTOR != 0u || !inside(at, PICO2_FLASH_SECTOR)) {
        return false;
    }
    return flash_safe_execute(erase_job, &job, 100u) == PICO_OK;
}

const urdos_flash osboot_flash = {
    NULL, OSBOOT_REGION_END, PICO2_FLASH_PAGE, PICO2_FLASH_SECTOR, region_read, region_program, region_erase, NULL, NULL,
};

/* The store, as main.c addresses it: offsets from PICO2_STORE_OFFSET. A deletion erases it; nothing here programs it. */
static bool store_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    (void)ctx;
    if (at > PICO2_STORE_SIZE || len > PICO2_STORE_SIZE - at) {
        return false;
    }
    memcpy(out, (const uint8_t *)(PICO2_STORE_BASE + at), len);
    return true;
}

static bool store_program(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    region_job job = { PICO2_STORE_OFFSET + at, data, len };

    (void)ctx;
    if (at % PICO2_FLASH_PAGE != 0u || len != PICO2_FLASH_PAGE || at >= PICO2_STORE_SIZE) {
        return false;
    }
    return flash_safe_execute(program_job, &job, 100u) == PICO_OK;
}

static bool store_erase(void *ctx, uint32_t at)
{
    region_job job = { PICO2_STORE_OFFSET + at, NULL, PICO2_FLASH_SECTOR };

    (void)ctx;
    if (at % PICO2_FLASH_SECTOR != 0u || at >= PICO2_STORE_SIZE) {
        return false;
    }
    return flash_safe_execute(erase_job, &job, 100u) == PICO_OK;
}

const urdos_flash osboot_store_flash = {
    NULL, PICO2_STORE_SIZE, PICO2_FLASH_PAGE, PICO2_FLASH_SECTOR, store_read, store_program, store_erase, NULL, NULL,
};

/* The life-cycle unit, one sector at PICO2_LC_OFFSET: the boot code marks it for a terminate and reads it at every start. */
static bool lc_read(void *ctx, uint32_t at, uint8_t *out, size_t len)
{
    (void)ctx;
    if (at > PICO2_FLASH_SECTOR || len > PICO2_FLASH_SECTOR - at) {
        return false;
    }
    memcpy(out, (const uint8_t *)(PICO2_FLASH_BASE + PICO2_LC_OFFSET + at), len);
    return true;
}

static bool lc_program(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    region_job job = { PICO2_LC_OFFSET + at, data, len };

    (void)ctx;
    if (at % PICO2_FLASH_PAGE != 0u || len != PICO2_FLASH_PAGE || at >= PICO2_FLASH_SECTOR) {
        return false;
    }
    return flash_safe_execute(program_job, &job, 100u) == PICO_OK;
}

static bool lc_erase(void *ctx, uint32_t at)
{
    region_job job = { PICO2_LC_OFFSET, NULL, PICO2_FLASH_SECTOR };

    (void)ctx;
    if (at != 0u) {
        return false;
    }
    return flash_safe_execute(erase_job, &job, 100u) == PICO_OK;
}

const urdos_flash osboot_lc_flash = {
    NULL, PICO2_FLASH_SECTOR, PICO2_FLASH_PAGE, PICO2_FLASH_SECTOR, lc_read, lc_program, lc_erase, NULL, NULL,
};

void osboot_medium(urdos_osu_medium *medium)
{
    memset(medium, 0, sizeof(*medium));
    medium->flash = &osboot_flash;
    medium->slot_at[0] = OSBOOT_SLOT_0;
    medium->slot_at[1] = OSBOOT_SLOT_1;
    medium->slot_size = OSBOOT_SLOT_SIZE;
    medium->payload_at = OSBOOT_PAYLOAD_AT;
    medium->record_at[0] = OSBOOT_RECORD_0;
    medium->record_at[1] = OSBOOT_RECORD_1;
    medium->carry_at = OSBOOT_CARRY_AT;
    medium->carry_size = OSBOOT_CARRY_SIZE;
    medium->store = &osboot_store_flash;
    medium->trust.keys = OSBOOT_KEYS;
    medium->trust.key_count = URDOS_OSU_KEYS_MAX;
    medium->trust.target = URDOS_OSU_TARGET_PICO2;
    medium->trust.roots = OSBOOT_ROOT_KEYS;
#if OSBOOT_HYBRID
    /* ECDSA and ML-DSA both (format 2), the port's verification (osboot_keys_pq.h). */
    medium->trust.pq = OSBOOT_PQ_KEYS;
    medium->trust.verify = urdos_mldsa_verify;
    medium->trust.root_public = OSBOOT_ROOT_ML;
#endif
    medium->lifecycle = &osboot_lc_flash;
}

uint8_t osboot_running_slot(void)
{
    /* ATRANS BASE is in units of 4 KB of the flash's storage addresses (RP2350 datasheet 12.14.4). */
    uint32_t base = (qmi_hw->atrans[OSBOOT_PANE] & QMI_ATRANS1_BASE_BITS) >> QMI_ATRANS1_BASE_LSB;
    uint8_t slot;

    for (slot = 0u; slot < 2u; slot++) {
        uint32_t at = ((slot == 0u) ? OSBOOT_SLOT_0 : OSBOOT_SLOT_1) + OSBOOT_PAYLOAD_AT;

        if (base == at / 4096u) {
            return slot;
        }
    }
    return 0xFFu;
}
