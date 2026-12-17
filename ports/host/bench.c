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

/* UrdOS: the power bench on the workstation (bench.h, register page UX-57). */
#define _POSIX_C_SOURCE 200809L
#include "bench.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../pico2/board.h"
#include "urdos/bench_power.h"

typedef struct {
    bool vbus;
    bool bor;
    uint16_t brownouts;
    uint32_t vsys_mv;
    uint32_t c1_mv;
    uint32_t sag_mv;
    bool sampling;
    uint64_t loading_until;
    uint64_t start_us;
} host_bench_model;

static host_bench_model g_model = { false, false, 0u, 4650u, 4950u, 300u, false, 0u, 0u };
static urdos_bench g_bench;
static uint8_t g_area_bytes[PICO2_BENCH_SCRATCH_SIZE];
static const urdos_bench_area g_area = { PICO2_BENCH_SCRATCH_OFFSET, PICO2_BENCH_SCRATCH_SIZE, PICO2_FLASH_SECTOR, PICO2_FLASH_PAGE };

static uint64_t now_us(void *ctx)
{
    struct timespec ts;

    (void)ctx;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

/* A level in millivolts as the ADC would read it through a divider of `div`. */
static uint16_t raw_of(uint32_t mv, uint32_t div)
{
    uint64_t raw = (uint64_t)mv * 4096u / ((uint64_t)URDOS_BENCH_ADC_REF_MV * div);

    return (raw > URDOS_BENCH_ADC_TOP) ? (uint16_t)URDOS_BENCH_ADC_TOP : (uint16_t)raw;
}

static void sample(void)
{
    uint32_t sag = (now_us(NULL) < g_model.loading_until) ? g_model.sag_mv : 0u;
    uint32_t vsys = (g_model.vsys_mv > sag) ? g_model.vsys_mv - sag : 0u;
    uint32_t c1 = (g_model.c1_mv > sag) ? g_model.c1_mv - sag : 0u;

    urdos_bench_stats_add(&g_bench.stats, raw_of(vsys, 3u), raw_of(c1, PICO2_C1_SENSE_NUM), PICO2_C1_SENSE_NUM, PICO2_C1_SENSE_DEN);
}

static void sampling(void *ctx, bool on)
{
    (void)ctx;
    g_model.sampling = on;
    sample();
}

static void drain(void *ctx)
{
    (void)ctx;
    if (g_model.sampling) {
        sample();
    }
}

static void facts(void *ctx, urdos_bench_facts *out)
{
    (void)ctx;
    out->vbus = g_model.vbus;
    out->simulated = true;
    out->count_restarted = false;
    /* RP2350 datasheet clause 6.4, Table 521: HAD_BOR bit 17, HAD_POR bit 16; Table 517: BOD's reset value 0xB1. */
    out->chip_reset = g_model.bor ? (1u << 17) : (1u << 16);
    out->bod = 0xB1u;
    out->brownouts = g_model.brownouts;
    out->uptime_ms = (uint32_t)((now_us(NULL) - g_model.start_us) / 1000u);
    out->clk_sys_hz = 150000000u;
}

static bool area_read(void *ctx, uint32_t offset, uint8_t *out, size_t len)
{
    (void)ctx;
    if (offset < g_area.offset || offset - g_area.offset > sizeof(g_area_bytes) || len > sizeof(g_area_bytes) - (offset - g_area.offset)) {
        return false;
    }
    memcpy(out, &g_area_bytes[offset - g_area.offset], len);
    return true;
}

static bool area_erase(void *ctx, uint32_t offset)
{
    (void)ctx;
    if (!urdos_bench_in_area(&g_area, offset, g_area.sector)) {
        return false;
    }
    memset(&g_area_bytes[offset - g_area.offset], 0xFF, g_area.sector);
    return true;
}

static bool area_program(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    size_t i;

    (void)ctx;
    if (len != g_area.page || !urdos_bench_in_area(&g_area, offset, g_area.page)) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        g_area_bytes[offset - g_area.offset + i] &= data[i];
    }
    return true;
}

/* One core here: the load's time is noted for the samples' sag, and the load runs on this thread alone. */
static bool second_start(void *ctx, uint64_t until)
{
    (void)ctx;
    g_model.loading_until = until;
    return false;
}

static const urdos_bench_port g_port = {
    NULL, &g_area, sampling, drain, NULL, facts, now_us, area_read, area_erase, area_program, second_start, NULL,
};

static bool number(const char *text, uint32_t max, uint32_t *value)
{
    char *end = NULL;
    unsigned long n = strtoul(text, &end, 10);

    if (end == text || *end != '\0' || n > max) {
        return false;
    }
    *value = (uint32_t)n;
    return true;
}

static bool word(const char *w)
{
    uint32_t n;

    if (strcmp(w, "vbus") == 0) {
        g_model.vbus = true;
    } else if (strcmp(w, "bor") == 0) {
        g_model.bor = true;
    } else if (strncmp(w, "brownouts=", 10u) == 0 && number(w + 10, 0xFFFFu, &n)) {
        g_model.brownouts = (uint16_t)n;
    } else if (strncmp(w, "vsys=", 5u) == 0 && number(w + 5, 6000u, &n)) {
        g_model.vsys_mv = n;
    } else if (strncmp(w, "c1=", 3u) == 0 && number(w + 3, 6000u, &n)) {
        g_model.c1_mv = n;
    } else if (strncmp(w, "sag=", 4u) == 0 && number(w + 4, 6000u, &n)) {
        g_model.sag_mv = n;
    } else {
        return false;
    }
    return true;
}

bool host_bench_attach(urdos_card *card, const char *spec)
{
    char copy[160];
    char *w;
    char *rest = NULL;

    memset(g_area_bytes, 0xFF, sizeof(g_area_bytes));
    g_model.start_us = now_us(NULL);
    if (spec != NULL) {
        if (strlen(spec) >= sizeof(copy)) {
            return false;
        }
        strcpy(copy, spec);
        for (w = strtok_r(copy, ",", &rest); w != NULL; w = strtok_r(NULL, ",", &rest)) {
            if (!word(w)) {
                return false;
            }
        }
    }
    urdos_bench_init(&g_bench, &g_port);
    card->bench = &g_bench;
    return true;
}
