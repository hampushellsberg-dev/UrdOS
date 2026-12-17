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
 * UrdOS on the Raspberry Pi Pico 2: the boot code of an OS update build, what the bootrom starts at the flash's start
 * (RP2350 datasheet 5.10.6, "Custom bootloader": "a bootloader is run before booting into an image. This could perform
 * additional validation"). It checks the exec slot's image (and activates a staged update first) with the core's
 * urdos_osu_boot, the same code the workstation's tests hold to every refusal, and only then jumps to the firmware of the
 * slot it decided on, mapped to the one address every image is linked at (osboot.h); a trial start under the watchdog.
 * An image that does not pass is never started: the boot code stays here with the card silent (SGP.25 v2.1 Annex A.3.1,
 * "the Initial TOE shall remain in its initial state or fail secure").
 *
 * What it is not yet: the first link of a signed chain. Until the board is sealed the bootrom
 * starts this code unchecked, and anyone who can write the flash can replace it; with sealing
 * the bootrom checks this code's signature (5.10.1) and the rollback floor moves into OTP
 * (5.1.11, 5.10.8: "separate OTP rows for the bootloader rollback version and the chained
 * executable image's"). Built as an ELF for its sizes only; nothing has run on a board.
 */
#include <stdint.h>

#include "hardware/structs/nvic.h"
#include "hardware/structs/qmi.h"
#include "hardware/structs/scb.h"
#include "hardware/structs/systick.h"
#include "hardware/sync.h"
#include "hardware/watchdog.h"
#include "hardware/xip_cache.h"

#include "osboot.h"
#include "urdos/osupdate.h"
#include "urdos/random.h"

static uint8_t g_unit[PICO2_FLASH_PAGE];

/*
 * The firmware started as the bootrom would start it: no interrupt enabled or pending, the SysTick off, its vector table
 * in VTOR, its stack pointer and reset handler from the table's first two words.
 */
static void __attribute__((noreturn)) launch(uint32_t vectors)
{
    const volatile uint32_t *table = (const volatile uint32_t *)vectors;
    uint32_t stack = table[0];
    uint32_t entry = table[1];
    unsigned i;

    (void)save_and_disable_interrupts();
    systick_hw->csr = 0u;
    for (i = 0u; i < sizeof(nvic_hw->icer) / sizeof(nvic_hw->icer[0]); i++) {
        nvic_hw->icer[i] = 0xFFFFFFFFu;
        nvic_hw->icpr[i] = 0xFFFFFFFFu;
    }
    scb_hw->vtor = vectors;
    __asm volatile("dsb\n\tisb\n\tcpsie i\n\tmsr msp, %0\n\tbx %1\n" : : "r"(stack), "r"(entry) : "memory");
    __builtin_unreachable();
}

/*
 * The slot's firmware made to appear at OSBOOT_FIRMWARE_ADDRESS: the second pane of the XIP window (ATRANS1) mapped onto
 * the slot's payload, BASE and SIZE in sectors (RP2350 datasheet Table 1416), then the cache flushed, since "the XIP cache
 * is fully virtually addressed, so a cache flush is required after changing the address translation".
 */
static void map_slot(uint8_t slot)
{
    uint32_t base = ((slot == 0u) ? OSBOOT_SLOT_0 : OSBOOT_SLOT_1) + OSBOOT_PAYLOAD_AT;

    qmi_hw->atrans[OSBOOT_PANE] = ((OSBOOT_FIRMWARE_MAX / PICO2_FLASH_SECTOR) << QMI_ATRANS1_SIZE_LSB) |
                                  ((base / PICO2_FLASH_SECTOR) & QMI_ATRANS1_BASE_BITS);
    xip_cache_invalidate_all();
}


int main(void)
{
    urdos_osu_medium medium;
    urdos_osu_boot_result result;

    /* The crypto library's arena, which the signature's verification takes its memory from (core/src/crypto_random.c). */
    urdos_crypto_arena_init();
    osboot_medium(&medium);
    result = urdos_osu_boot(&medium, g_unit, sizeof(g_unit));
    /*
     * A TERMINATED card answers NONE: nothing is started, the card stays silent,
     * and its record and life-cycle unit are what a reading of the flash inspects.
     */
    if (result.answer == URDOS_OSU_BOOT_RUN) {
        map_slot(result.slot);
        if (result.trial) {
            watchdog_enable(OSBOOT_TRIAL_WATCHDOG_MS, true);
        }
        launch(OSBOOT_FIRMWARE_ADDRESS);
    }
    for (;;) {
        __wfi();
    }
}
