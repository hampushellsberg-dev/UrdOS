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
 * UrdOS on the Pico 2: the power bench's port (bench.h, register page UX-57).
 *
 * Samples: the ADC free running in round robin over inputs 0 (C1) and 3 (VSYS), RP2350 datasheet clause 12.4.3.2 and
 * 12.4.3.3, at 4,000 conversions a second (2,000 a channel), into its FIFO and by DMA (DREQ_ADC) into a ring of 2,048
 * samples, 512 ms. The DMA runs on while a flash operation has the interrupts off; the ring is read by a repeating timer
 * every 20 ms while a command runs, after each operation of the load and before a report. A sample the ring lost (the
 * DMA a lap ahead of the reader), an overflow of the ADC's FIFO or a conversion with its error bit set (clause 12.4.3.5)
 * marks the report's samples as lost and starts the pairs again.
 *
 * The board's facts: VBUS sense on GPIO24, POWMAN CHIP_RESET (offset 0x2c, RP2350 datasheet clause 6.4 Table 521:
 * HAD_POR bit 16, HAD_BOR bit 17) and BOD (offset 0x1c, Table 517). The brown-out count is a word of RAM the start code
 * does not clear (the SDK's .uninitialized_data), held by a check word: a power-on reset (HAD_POR) clears it, a brown-out
 * reset (HAD_BOR) counts one, and a check word that does not match says the count restarted. That the RAM keeps the count
 * across a brown-out reset is expected, not measured; the BOD watches DVDD, the core supply (clause 6.4), and not VSYS.
 *
 * The load: core 0 runs the core's loop (core/src/bench_power.c), core 1 signs until the same time. The arena of the
 * crypto library (core/src/crypto_random.c) has no lock of its own, so every mbedtls_calloc and mbedtls_free of this
 * firmware goes through a spin lock (the link's --wrap). The flash is erased and programmed through flash_safe_execute,
 * which pauses core 1 (the SDK's multicore lockout) and turns core 0's interrupts off for each operation.
 */
#include "bench.h"

#include <string.h>

#include "board.h"
#include "contact.h"
#include "hardware/adc.h"
#include "hardware/clocks.h"
#include "hardware/dma.h"
#include "hardware/flash.h"
#include "hardware/gpio.h"
#include "hardware/structs/powman.h"
#include "hardware/sync.h"
#include "pico/flash.h"
#include "pico/multicore.h"
#include "pico/platform/sections.h"
#include "pico/time.h"
#include "urdos/bench_power.h"

/* 48 MHz / 12,000: a conversion every 250 us, the two inputs in turn (clause 12.4.3.2: a period of 1 + INT + FRAC / 256). */
#define ADC_CLKDIV 11999.0f
/* The ring: 2,048 samples of 16 bits, 4,096 octets, aligned to its size for the DMA's ring on the write address. */
#define RING_BITS 12u
#define RING_SAMPLES (1u << (RING_BITS - 1u))
/* A run of the DMA long enough for any command: 2^28 - 1 samples, some 18 hours at 4,000 a second. */
#define DMA_COUNT 0x0FFFFFFFu
#define DRAIN_MS 20
#define CHECK_MAGIC 0x55B0B0D5u

static uint16_t g_ring[RING_SAMPLES] __attribute__((aligned(1u << RING_BITS)));
static int g_dma = -1;
static uint32_t g_read;
static bool g_sampling;
static repeating_timer_t g_drain_timer;
static bool g_timer_on;
static uint32_t g_hold_state;

static uint32_t __uninitialized_ram(g_brownouts);
static uint32_t __uninitialized_ram(g_brownouts_check);
static bool g_count_restarted;
static uint32_t g_chip_reset;

static urdos_bench g_bench;

/* ---- the arena's lock ---- */

static spin_lock_t *g_arena_lock;

void *__real_mbedtls_calloc(size_t n, size_t size);
void __real_mbedtls_free(void *ptr);
void *__wrap_mbedtls_calloc(size_t n, size_t size);
void __wrap_mbedtls_free(void *ptr);

void *__wrap_mbedtls_calloc(size_t n, size_t size)
{
    void *p;
    uint32_t state;

    if (g_arena_lock == NULL) {
        return __real_mbedtls_calloc(n, size);
    }
    state = spin_lock_blocking(g_arena_lock);
    p = __real_mbedtls_calloc(n, size);
    spin_unlock(g_arena_lock, state);
    return p;
}

void __wrap_mbedtls_free(void *ptr)
{
    uint32_t state;

    if (g_arena_lock == NULL) {
        __real_mbedtls_free(ptr);
        return;
    }
    state = spin_lock_blocking(g_arena_lock);
    __real_mbedtls_free(ptr);
    spin_unlock(g_arena_lock, state);
}

/* ---- the samples ---- */

static uint32_t written(void)
{
    return DMA_COUNT - (dma_hw->ch[g_dma].transfer_count & DMA_CH0_TRANS_COUNT_COUNT_BITS);
}

/* The DMA and the ADC started again from the ring's start, C1 first. */
static void restart(void)
{
    dma_channel_config c = dma_channel_get_default_config((uint)g_dma);

    adc_run(false);
    dma_channel_abort((uint)g_dma);
    adc_fifo_drain();
    adc_hw->fcs |= ADC_FCS_OVER_BITS | ADC_FCS_UNDER_BITS;
    adc_select_input(PICO2_ADC_C1);
    adc_set_round_robin((1u << PICO2_ADC_C1) | (1u << PICO2_ADC_VSYS));
    channel_config_set_transfer_data_size(&c, DMA_SIZE_16);
    channel_config_set_read_increment(&c, false);
    channel_config_set_write_increment(&c, true);
    channel_config_set_ring(&c, true, RING_BITS);
    channel_config_set_dreq(&c, DREQ_ADC);
    dma_channel_configure((uint)g_dma, &c, g_ring, &adc_hw->fifo, dma_encode_transfer_count(DMA_COUNT), true);
    g_read = 0u;
    adc_run(true);
}

/* What the ring holds since the last look, a pair at a time; with the interrupts off (the timer drains too). */
static void drain(void *ctx)
{
    uint32_t state;
    uint32_t now;

    (void)ctx;
    state = save_and_disable_interrupts();
    if (g_sampling) {
        now = written();
        /* A lap, or near one: the DMA could overwrite the oldest while they are read. */
        if (now - g_read > RING_SAMPLES - 64u || (adc_hw->fcs & (ADC_FCS_OVER_BITS | ADC_FCS_UNDER_BITS)) != 0u) {
            g_bench.stats.lost = true;
            restart();
        } else {
            while (now - g_read >= 2u) {
                uint16_t c1 = g_ring[g_read % RING_SAMPLES];
                uint16_t vsys = g_ring[(g_read + 1u) % RING_SAMPLES];

                g_read += 2u;
                if (((c1 | vsys) & ADC_FIFO_ERR_BITS) != 0u) {
                    g_bench.stats.lost = true;
                    continue;
                }
                urdos_bench_stats_add(&g_bench.stats, vsys, c1, PICO2_C1_SENSE_NUM, PICO2_C1_SENSE_DEN);
            }
        }
    }
    restore_interrupts(state);
}

static bool drain_tick(repeating_timer_t *timer)
{
    (void)timer;
    drain(NULL);
    return true;
}

static void sampling(void *ctx, bool on)
{
    (void)ctx;
    if (on && !g_sampling) {
        restart();
        g_sampling = true;
        g_timer_on = add_repeating_timer_ms(-DRAIN_MS, drain_tick, NULL, &g_drain_timer);
    } else if (!on && g_sampling) {
        if (g_timer_on) {
            (void)cancel_repeating_timer(&g_drain_timer);
            g_timer_on = false;
        }
        drain(NULL);
        g_sampling = false;
        adc_run(false);
        dma_channel_abort((uint)g_dma);
        adc_fifo_drain();
    }
}

static void hold(void *ctx, bool held)
{
    (void)ctx;
    if (held) {
        g_hold_state = save_and_disable_interrupts();
    } else {
        restore_interrupts(g_hold_state);
    }
}

static void facts(void *ctx, urdos_bench_facts *out)
{
    (void)ctx;
    out->vbus = gpio_get(PICO2_PIN_VBUS_SENSE);
    out->simulated = false;
    out->count_restarted = g_count_restarted;
    out->chip_reset = g_chip_reset;
    out->bod = powman_hw->bod;
    out->brownouts = (uint16_t)((g_brownouts > 0xFFFFu) ? 0xFFFFu : g_brownouts);
    out->uptime_ms = (uint32_t)(time_us_64() / 1000u);
    out->clk_sys_hz = clock_get_hz(clk_sys);
    /* What the start measured from RST to the ATR (contact.c, register page UD-33). */
    out->rst_to_atr_us = urdos_contact_rst_to_atr(&out->atr_from_arm);
}

static uint64_t now_us(void *ctx)
{
    (void)ctx;
    return time_us_64();
}

/* ---- the scratch area ---- */

static const urdos_bench_area g_area = { PICO2_BENCH_SCRATCH_OFFSET, PICO2_BENCH_SCRATCH_SIZE, PICO2_FLASH_SECTOR, PICO2_FLASH_PAGE };

typedef struct {
    uint32_t offset;
    const uint8_t *data;
} scratch_job;

static void scratch_erase_job(void *param)
{
    const scratch_job *job = param;

    flash_range_erase(job->offset, PICO2_FLASH_SECTOR);
}

static void scratch_program_job(void *param)
{
    const scratch_job *job = param;

    flash_range_program(job->offset, job->data, PICO2_FLASH_PAGE);
}

static bool area_read(void *ctx, uint32_t offset, uint8_t *out, size_t len)
{
    (void)ctx;
    if (offset < g_area.offset || offset - g_area.offset > g_area.size || len > g_area.size - (offset - g_area.offset)) {
        return false;
    }
    memcpy(out, (const uint8_t *)(PICO2_FLASH_BASE + offset), len);
    return true;
}

/* Each operation held to the area once more here, before the flash is asked: the store's pages are never reached. */
static bool area_erase(void *ctx, uint32_t offset)
{
    scratch_job job = { offset, NULL };

    (void)ctx;
    if (!urdos_bench_in_area(&g_area, offset, PICO2_FLASH_SECTOR)) {
        return false;
    }
    return flash_safe_execute(scratch_erase_job, &job, 100u) == PICO_OK;
}

static bool area_program(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    scratch_job job = { offset, data };

    (void)ctx;
    if (len != PICO2_FLASH_PAGE || !urdos_bench_in_area(&g_area, offset, PICO2_FLASH_PAGE)) {
        return false;
    }
    return flash_safe_execute(scratch_program_job, &job, 100u) == PICO_OK;
}

/* ---- core 1 ---- */

static uint32_t g_core1_stack[PICO2_BENCH_CORE1_STACK / 4u];
static volatile uint64_t g_until;
static volatile uint32_t g_asked;
static volatile uint32_t g_done;
static volatile uint32_t g_signs;
static volatile uint16_t g_failures;

/* Core 1: parked until a load asks, then signs until the load's end; the multicore lockout pauses it for the flash. */
void pico2_bench_core1(void);
void pico2_bench_core1(void)
{
    uint32_t seen = 0u;

    (void)flash_safe_execute_core_init();
    for (;;) {
        urdos_bench_signer signer;
        uint32_t signs = 0u;
        uint16_t failures = 0u;

        while (g_asked == seen) {
            __wfe();
        }
        seen = g_asked;
        __dmb();
        urdos_bench_signer_init(&signer, 1u);
        while (time_us_64() < g_until) {
            if (urdos_bench_sign(&signer)) {
                signs++;
            } else {
                failures++;
            }
        }
        g_signs = signs;
        g_failures = failures;
        __dmb();
        g_done = seen;
        __sev();
    }
}

static bool second_start(void *ctx, uint64_t until)
{
    (void)ctx;
    g_until = until;
    __dmb();
    g_asked = g_asked + 1u;
    __sev();
    return true;
}

/* The second core's count; one that has not ended 2 s after the load (a signature takes far less) counts as a failure. */
static void second_wait(void *ctx, uint32_t *signs, uint16_t *failures)
{
    uint64_t limit = g_until + 2000000u;

    (void)ctx;
    while (g_done != g_asked && time_us_64() < limit) {
        tight_loop_contents();
    }
    __dmb();
    if (g_done != g_asked) {
        *signs = 0u;
        *failures = 1u;
        return;
    }
    *signs = g_signs;
    *failures = g_failures;
}

static const urdos_bench_port g_port = {
    NULL, &g_area, sampling, drain, hold, facts, now_us, area_read, area_erase, area_program, second_start, second_wait,
};

void pico2_bench_attach(urdos_card *card)
{
    /* The brown-out count first, before anything can reset the board again. */
    g_chip_reset = powman_hw->chip_reset;
    if ((g_chip_reset & POWMAN_CHIP_RESET_HAD_POR_BITS) != 0u) {
        g_brownouts = 0u;
    } else if (g_brownouts_check != (CHECK_MAGIC ^ g_brownouts)) {
        g_brownouts = 0u;
        g_count_restarted = true;
    }
    if ((g_chip_reset & POWMAN_CHIP_RESET_HAD_BOR_BITS) != 0u) {
        g_brownouts++;
    }
    g_brownouts_check = CHECK_MAGIC ^ g_brownouts;

    gpio_init(PICO2_PIN_VBUS_SENSE);
    gpio_set_dir(PICO2_PIN_VBUS_SENSE, GPIO_IN);
    adc_init();
    adc_gpio_init(PICO2_PIN_VCC_SENSE);
    adc_gpio_init(PICO2_PIN_VSYS_SENSE);
    adc_set_clkdiv(ADC_CLKDIV);
    /* The FIFO: on, DREQ at one sample, the error bit kept in bit 15, twelve bits (no shift). */
    adc_fifo_setup(true, true, 1u, true, false);
    g_dma = dma_claim_unused_channel(true);

    g_arena_lock = spin_lock_instance((uint)spin_lock_claim_unused(true));
    multicore_launch_core1_with_stack(pico2_bench_core1, g_core1_stack, sizeof(g_core1_stack));
    /*
     * Until core 1 has taken its part in the lockout, the SDK refuses every flash operation (multicore_lockout_ready):
     * the store's included. Waited for, 100 ms at most.
     */
    {
        uint64_t limit = time_us_64() + 100000u;

        while (!multicore_lockout_victim_is_initialized(1u) && time_us_64() < limit) {
            tight_loop_contents();
        }
    }

    urdos_bench_init(&g_bench, &g_port);
    card->bench = &g_bench;
}
