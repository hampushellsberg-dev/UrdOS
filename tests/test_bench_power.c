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
 * UrdOS tests: the power bench command (register page UX-57, urdos/bench_power.h).
 *
 * In every build: the command's coding against the card's own tables (a class no row of TS 102 221 v18.4 or GPCS v2.4
 * has), its logic on a port of the test's own (a clock that moves by a step a call, a flash of the scratch area that
 * refuses what flash refuses and records any operation outside the area), and the board's memory map: the scratch area
 * of ports/pico2/board.h held against the store, the life-cycle unit, the boot area and the firmware, sector by sector
 * through the same check the load makes before every operation. With the option bench_power: the command through the card
 * (urdos_card_apdu and T = 0) on a card whose store is the flash model, whose operations do not move; without it the card
 * answers the class '6E 00' as any other it has no row for.
 */
#include <stdio.h>
#include <string.h>

#include "../ports/pico2/board.h"
#include "check.h"
#include "flash_model.h"
#include "support.h"
#include "urdos/atr.h"
#include "urdos/bench_power.h"
#include "urdos/selftest.h"
#include "urdos/card.h"
#include "urdos/cla.h"
#include "urdos/ins.h"
#include "urdos/iso_t0.h"

#ifndef URDOS_BENCH_POWER
#define URDOS_BENCH_POWER 0
#endif

/* ---- a port of the test's own ---- */

#define SECTOR 4096u
#define PAGE 256u
#define AREA_SECTORS 4u
#define AREA_OFFSET 0x00200000u

typedef struct {
    uint8_t flash[AREA_SECTORS * SECTOR];
    uint64_t now;
    uint64_t step;
    unsigned outside;
    unsigned violations;
    unsigned erases;
    unsigned programs;
    unsigned drains;
    unsigned holds;
    bool held;
    bool sampling;
    unsigned sampling_on;
    unsigned sampling_off;
    bool refuse_erase;
    bool second;
    uint64_t second_until;
    urdos_bench_facts facts;
    uint16_t vsys_raw;
    uint16_t c1_raw;
} fake_port;

static fake_port fake;
static urdos_bench bench;
static urdos_bench_area area = { AREA_OFFSET, AREA_SECTORS * SECTOR, SECTOR, PAGE };

static bool fake_in(uint32_t offset, size_t len)
{
    return offset >= AREA_OFFSET && offset - AREA_OFFSET <= sizeof(fake.flash) - len;
}

static void fake_sampling(void *ctx, bool on)
{
    (void)ctx;
    fake.sampling = on;
    if (on) {
        fake.sampling_on++;
    } else {
        fake.sampling_off++;
    }
}

static void fake_drain(void *ctx)
{
    (void)ctx;
    fake.drains++;
    CHECK(!fake.held);
    urdos_bench_stats_add(&bench.stats, fake.vsys_raw, fake.c1_raw, 2u, 1u);
}

static void fake_hold(void *ctx, bool held)
{
    (void)ctx;
    CHECK(fake.held != held);
    fake.held = held;
    fake.holds++;
}

static void fake_facts(void *ctx, urdos_bench_facts *facts)
{
    (void)ctx;
    *facts = fake.facts;
}

static uint64_t fake_now(void *ctx)
{
    (void)ctx;
    fake.now += fake.step;
    return fake.now;
}

static bool fake_read(void *ctx, uint32_t offset, uint8_t *dst, size_t len)
{
    (void)ctx;
    if (!fake_in(offset, len)) {
        fake.outside++;
        return false;
    }
    memcpy(dst, &fake.flash[offset - AREA_OFFSET], len);
    return true;
}

static bool fake_erase(void *ctx, uint32_t offset)
{
    (void)ctx;
    if (!fake_in(offset, SECTOR) || offset % SECTOR != 0u) {
        fake.outside++;
        return false;
    }
    if (fake.refuse_erase) {
        return false;
    }
    memset(&fake.flash[offset - AREA_OFFSET], 0xFF, SECTOR);
    fake.erases++;
    return true;
}

static bool fake_program(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    size_t i;

    (void)ctx;
    if (!fake_in(offset, len) || len != PAGE || offset % PAGE != 0u) {
        fake.outside++;
        return false;
    }
    for (i = 0u; i < len; i++) {
        uint8_t *at = &fake.flash[offset - AREA_OFFSET + i];

        /* NOR flash: a program only clears bits. */
        if ((uint8_t)(*at & data[i]) != data[i]) {
            fake.violations++;
        }
        *at &= data[i];
    }
    fake.programs++;
    return true;
}

static bool fake_second_start(void *ctx, uint64_t until)
{
    (void)ctx;
    fake.second_until = until;
    return fake.second;
}

static void fake_second_wait(void *ctx, uint32_t *signs, uint16_t *failures)
{
    (void)ctx;
    *signs = 7u;
    *failures = 1u;
}

static urdos_bench_port port = {
    NULL, &area, fake_sampling, fake_drain, fake_hold, fake_facts, fake_now, fake_read, fake_erase, fake_program,
    fake_second_start, fake_second_wait,
};

static void fake_reset(void)
{
    memset(&fake, 0, sizeof(fake));
    memset(fake.flash, 0xFF, sizeof(fake.flash));
    fake.step = 1000u;
    fake.vsys_raw = 1800u;
    fake.c1_raw = 3000u;
    urdos_bench_init(&bench, &port);
}

static unsigned get16(const uint8_t *at)
{
    return ((unsigned)at[0] << 8) | at[1];
}

static unsigned long get32(const uint8_t *at)
{
    return ((unsigned long)at[0] << 24) | ((unsigned long)at[1] << 16) | ((unsigned long)at[2] << 8) | at[3];
}

static size_t bench_run(const uint8_t *apdu, size_t len, uint8_t *answer)
{
    return urdos_bench_apdu(&bench, apdu, len, answer, URDOS_BENCH_REPORT_LEN + 2u);
}

static unsigned sw_of(const uint8_t *answer, size_t n)
{
    return (n < 2u) ? 0u : (((unsigned)answer[n - 2u] << 8) | answer[n - 1u]);
}

/* ---- the coding ---- */

static void test_coding(void)
{
    urdos_cla cla = urdos_cla_decode(URDOS_BENCH_CLA);
    unsigned i;

    /* TS 102 221 v18.4 clause 10.1.1: b5 is 0 in every class of Tables 10.3 and 10.4a; the card has no group for it. */
    CHECK((URDOS_BENCH_CLA & 0x10u) != 0u);
    CHECK_EQ_U(cla.group, URDOS_CLA_GROUP_NONE);
    /* GPCS v2.4 clause 11.1.4: Table 11-11 has b7 b6 '00', Table 11-12 b7 '1'; 'BX' is b7 b6 '01'. */
    CHECK_EQ_U(URDOS_BENCH_CLA & 0x60u, 0x20u);
    /* Not a reader's own class ('FF', the PPS of ISO/IEC 7816-3 and PC/SC's pseudo-APDUs). */
    CHECK(URDOS_BENCH_CLA != 0xFFu);
    /* Clause 7.2.2.3, Tables 7.1 and 7.2: an INS of '6X' or '9X' is a procedure or status byte. */
    CHECK((URDOS_BENCH_INS & 0xF0u) != 0x60u && (URDOS_BENCH_INS & 0xF0u) != 0x90u);
    /* No row of Table 10.5, TS 102 222 Table 1 or the GP rows the card has uses the INS. */
    for (i = 0u; i < (unsigned)URDOS_CMD_COUNT; i++) {
        CHECK(urdos_ins_rows[i].ins != URDOS_BENCH_INS);
    }
    for (i = 0u; i < SPEC_INS_ROWS; i++) {
        CHECK(SPEC_INS[i].ins != URDOS_BENCH_INS);
    }
    for (i = 0u; i < SPEC_INS_102222_ROWS; i++) {
        CHECK(SPEC_INS_102222[i].ins != URDOS_BENCH_INS);
    }
    CHECK(URDOS_BENCH_P2_REPORT != URDOS_BENCH_P2_LOAD);
    {
        /* What the card hands to the bench: the class, the instruction and P1, with a bench given; nothing else. */
        uint8_t header[5] = { URDOS_BENCH_CLA, URDOS_BENCH_INS, URDOS_BENCH_P1, 0x77u, 0u };

        fake_reset();
        CHECK(urdos_bench_claims(&bench, header, 5u));
        CHECK(urdos_bench_claims(&bench, header, 4u));
        CHECK(!urdos_bench_claims(&bench, header, 3u));
        CHECK(!urdos_bench_claims(NULL, header, 5u));
        CHECK(!urdos_bench_claims(&bench, NULL, 5u));
        header[2] = 0x00u;
        CHECK(!urdos_bench_claims(&bench, header, 5u));
        header[2] = URDOS_BENCH_P1;
        header[1] = 0xB0u;
        CHECK(!urdos_bench_claims(&bench, header, 5u));
        header[1] = URDOS_BENCH_INS;
        header[0] = 0x00u;
        CHECK(!urdos_bench_claims(&bench, header, 5u));
        header[0] = URDOS_BENCH_CLA;
        bench.port = NULL;
        CHECK(!urdos_bench_claims(&bench, header, 5u));
        bench.port = &port;
    }
    /* The report fits a short response and is the length its table ends at. */
#define LAST_END(name, offset, length) end = ((offset) + (length) > end) ? (offset) + (length) : end;
    {
        unsigned end = 0u;

        URDOS_BENCH_REPORT(LAST_END)
        CHECK_EQ_U(end, URDOS_BENCH_REPORT_LEN);
    }
#undef LAST_END
    CHECK(URDOS_BENCH_REPORT_LEN <= 256u);
    {
        /* The load's header is Lc, the report's and any other's Le. */
        uint8_t header[5] = { URDOS_BENCH_CLA, URDOS_BENCH_INS, URDOS_BENCH_P1, URDOS_BENCH_P2_LOAD, 2u };

        CHECK(!urdos_bench_p3_is_le(header));
        header[3] = URDOS_BENCH_P2_REPORT;
        CHECK(urdos_bench_p3_is_le(header));
        header[3] = 0x03u;
        CHECK(urdos_bench_p3_is_le(header));
    }
}

/* ---- the samples ---- */

static void test_samples(void)
{
    urdos_bench_stats stats;

    /* 12 bits against 3.3 V: 4096 would be the reference itself. */
    CHECK_EQ_U(urdos_bench_mv(0u, 3u, 1u), 0u);
    CHECK_EQ_U(urdos_bench_mv(2048u, 1u, 1u), 1650u);
    CHECK_EQ_U(urdos_bench_mv(2048u, 3u, 1u), 4950u);
    CHECK_EQ_U(urdos_bench_mv(4095u, 1u, 1u), 3299u);
    CHECK_EQ_U(urdos_bench_mv(4095u, 2u, 1u), 6598u);
    CHECK_EQ_U(urdos_bench_mv(1000u, 3u, 2u), 1208u);
    CHECK_EQ_U(urdos_bench_mv(4095u, 100u, 1u), 0xFFFFu);
    CHECK_EQ_U(urdos_bench_mv(4095u, 1u, 0u), 0u);

    urdos_bench_stats_clear(&stats);
    CHECK_EQ_U(stats.vsys.count, 0u);
    CHECK_EQ_U(stats.vsys.min, 0xFFFFu);
    CHECK_EQ_U(stats.vsys.max, 0u);
    urdos_bench_stats_add(&stats, 2048u, 1000u, 2u, 1u);
    urdos_bench_stats_add(&stats, 1024u, 2000u, 2u, 1u);
    urdos_bench_stats_add(&stats, 3072u, 1500u, 2u, 1u);
    CHECK_EQ_U(stats.vsys.count, 3u);
    CHECK_EQ_U(stats.c1.count, 3u);
    CHECK_EQ_U(stats.vsys.min, urdos_bench_mv(1024u, 3u, 1u));
    CHECK_EQ_U(stats.vsys.max, urdos_bench_mv(3072u, 3u, 1u));
    CHECK_EQ_U(stats.vsys.sum, (unsigned long)urdos_bench_mv(1024u, 3u, 1u) + urdos_bench_mv(2048u, 3u, 1u) + urdos_bench_mv(3072u, 3u, 1u));
    CHECK_EQ_U(stats.c1.min, urdos_bench_mv(1000u, 2u, 1u));
    CHECK_EQ_U(stats.c1.max, urdos_bench_mv(2000u, 2u, 1u));
    CHECK(!stats.c1_clipped);
    urdos_bench_stats_add(&stats, 100u, URDOS_BENCH_ADC_TOP - 1u, 2u, 1u);
    CHECK(!stats.c1_clipped);
    urdos_bench_stats_add(&stats, 100u, URDOS_BENCH_ADC_TOP, 2u, 1u);
    CHECK(stats.c1_clipped);
    urdos_bench_stats_clear(&stats);
    CHECK(!stats.c1_clipped && !stats.lost && stats.c1.count == 0u && stats.c1.sum == 0u);
}

/* ---- the area ---- */

static void test_area(void)
{
    urdos_bench_area bad;

    CHECK(urdos_bench_in_area(&area, AREA_OFFSET, SECTOR));
    CHECK(urdos_bench_in_area(&area, AREA_OFFSET + (AREA_SECTORS - 1u) * SECTOR, SECTOR));
    CHECK(!urdos_bench_in_area(&area, AREA_OFFSET + AREA_SECTORS * SECTOR, SECTOR));
    CHECK(!urdos_bench_in_area(&area, AREA_OFFSET - SECTOR, SECTOR));
    CHECK(!urdos_bench_in_area(&area, AREA_OFFSET + PAGE, SECTOR));
    CHECK(urdos_bench_in_area(&area, AREA_OFFSET + PAGE, PAGE));
    CHECK(urdos_bench_in_area(&area, AREA_OFFSET + AREA_SECTORS * SECTOR - PAGE, PAGE));
    CHECK(!urdos_bench_in_area(&area, AREA_OFFSET + AREA_SECTORS * SECTOR, PAGE));
    CHECK(!urdos_bench_in_area(&area, AREA_OFFSET + 1u, PAGE));
    CHECK(!urdos_bench_in_area(&area, AREA_OFFSET, PAGE + 1u));
    CHECK(!urdos_bench_in_area(&area, AREA_OFFSET, 0u));
    /* Far past the area, where a sum would wrap. */
    CHECK(!urdos_bench_in_area(&area, 0xFFFFF000u, SECTOR));
    CHECK(!urdos_bench_in_area(&area, 0xFFFFFF00u, PAGE));
    CHECK(!urdos_bench_in_area(NULL, AREA_OFFSET, SECTOR));
    bad = area;
    bad.offset = AREA_OFFSET + PAGE;
    CHECK(!urdos_bench_in_area(&bad, AREA_OFFSET + PAGE, PAGE));
    bad = area;
    bad.size = SECTOR + PAGE;
    CHECK(!urdos_bench_in_area(&bad, AREA_OFFSET, SECTOR));
    bad = area;
    bad.sector = 0u;
    CHECK(!urdos_bench_in_area(&bad, AREA_OFFSET, SECTOR));
    bad = area;
    bad.page = 0u;
    CHECK(!urdos_bench_in_area(&bad, AREA_OFFSET, SECTOR));
    bad = area;
    bad.size = 0u;
    CHECK(!urdos_bench_in_area(&bad, AREA_OFFSET, SECTOR));
    /* A page larger than the whole area (an area of one sector whose page is two): refused, not wrapped. */
    bad = area;
    bad.size = SECTOR;
    bad.page = 2u * SECTOR;
    CHECK(!urdos_bench_in_area(&bad, AREA_OFFSET, 2u * SECTOR));
}

/*
 * The board's memory map (ports/pico2/board.h): every sector of the whole flash that the load's check lets through lies
 * in the scratch area, and none of them in the store, the life-cycle unit, the boot area or the first slot (where the
 * default build's firmware is held by its linker script, at most a slot's payload from the flash's start).
 */
static void test_board_map(void)
{
    const urdos_bench_area board = { PICO2_BENCH_SCRATCH_OFFSET, PICO2_BENCH_SCRATCH_SIZE, PICO2_FLASH_SECTOR, PICO2_FLASH_PAGE };
    const uint32_t firmware_end = 0x00010000u + PICO2_FIRMWARE_SIZE;
    uint32_t at;
    unsigned let = 0u;

    CHECK(PICO2_BENCH_SCRATCH_OFFSET >= firmware_end);
    CHECK(PICO2_BENCH_SCRATCH_OFFSET + PICO2_BENCH_SCRATCH_SIZE <= PICO2_STORE_AREA_OFFSET);
    CHECK(PICO2_STORE_OFFSET + PICO2_STORE_SIZE == PICO2_LC_OFFSET);
    CHECK_EQ_U(PICO2_BENCH_SCRATCH_SIZE / PICO2_FLASH_SECTOR, PICO2_BENCH_SCRATCH_SECTORS);
    for (at = 0u; at < PICO2_FLASH_SIZE; at += PICO2_FLASH_SECTOR) {
        uint32_t p;

        if (urdos_bench_in_area(&board, at, PICO2_FLASH_SECTOR)) {
            let++;
            CHECK(at >= PICO2_BENCH_SCRATCH_OFFSET && at < PICO2_BENCH_SCRATCH_OFFSET + PICO2_BENCH_SCRATCH_SIZE);
            CHECK(at + PICO2_FLASH_SECTOR <= PICO2_STORE_AREA_OFFSET);
            CHECK(at >= firmware_end);
        } else {
            CHECK(at < PICO2_BENCH_SCRATCH_OFFSET || at >= PICO2_BENCH_SCRATCH_OFFSET + PICO2_BENCH_SCRATCH_SIZE);
        }
        for (p = at; p < at + PICO2_FLASH_SECTOR; p += PICO2_FLASH_PAGE) {
            if (urdos_bench_in_area(&board, p, PICO2_FLASH_PAGE)) {
                CHECK(p >= PICO2_BENCH_SCRATCH_OFFSET && p + PICO2_FLASH_PAGE <= PICO2_BENCH_SCRATCH_OFFSET + PICO2_BENCH_SCRATCH_SIZE);
                CHECK(p + PICO2_FLASH_PAGE <= PICO2_STORE_AREA_OFFSET);
            }
        }
    }
    CHECK_EQ_U(let, PICO2_BENCH_SCRATCH_SECTORS);
    /* Not a sector of the store nor the life-cycle unit, whatever their size: the store's area is the flash's end. */
    for (at = PICO2_STORE_AREA_OFFSET; at < PICO2_FLASH_SIZE; at += PICO2_FLASH_SECTOR) {
        CHECK(!urdos_bench_in_area(&board, at, PICO2_FLASH_SECTOR));
    }
}

/* ---- the command on the test's port ---- */

static void test_report(void)
{
    static const uint8_t report[] = { URDOS_BENCH_CLA, URDOS_BENCH_INS, URDOS_BENCH_P1, URDOS_BENCH_P2_REPORT, URDOS_BENCH_REPORT_LEN };
    uint8_t apdu[8];
    uint8_t answer[URDOS_BENCH_REPORT_LEN + 2u];
    size_t n;

    fake_reset();
    fake.facts.vbus = false;
    fake.facts.chip_reset = 0x00010000u;
    fake.facts.bod = 0x000000B1u;
    fake.facts.brownouts = 3u;
    fake.facts.uptime_ms = 123456u;
    fake.facts.clk_sys_hz = 150000000u;
    fake.facts.rst_to_atr_us = 1234u;

    /* Le other than the report's length, or none: '6C 42'; a data field: '67 00'. */
    memcpy(apdu, report, sizeof(report));
    apdu[4] = 0x00u;
    n = bench_run(apdu, 5u, answer);
    CHECK_EQ_U(n, 2u);
    CHECK_EQ_U(sw_of(answer, n), 0x6C00u | URDOS_BENCH_REPORT_LEN);
    apdu[4] = URDOS_BENCH_REPORT_LEN - 1u;
    n = bench_run(apdu, 5u, answer);
    CHECK_EQ_U(sw_of(answer, n), 0x6C00u | URDOS_BENCH_REPORT_LEN);
    n = bench_run(apdu, 4u, answer);
    CHECK_EQ_U(sw_of(answer, n), 0x6C00u | URDOS_BENCH_REPORT_LEN);
    apdu[4] = 1u;
    apdu[5] = 0u;
    n = bench_run(apdu, 6u, answer);
    CHECK_EQ_U(sw_of(answer, n), 0x6700u);
    /* A P2 of none of the three ('03', the self-test of UX-92, is the card's before the bench's): '6A 86'. */
    memcpy(apdu, report, sizeof(report));
    apdu[3] = 0x04u;
    n = bench_run(apdu, 5u, answer);
    CHECK_EQ_U(n, 2u);
    CHECK_EQ_U(sw_of(answer, n), 0x6A86u);
    apdu[3] = 0x00u;
    n = bench_run(apdu, 5u, answer);
    CHECK_EQ_U(sw_of(answer, n), 0x6A86u);
    /* Too small a buffer: nothing. */
    CHECK_EQ_U(urdos_bench_apdu(&bench, report, sizeof(report), answer, URDOS_BENCH_REPORT_LEN + 1u), 0u);
    CHECK_EQ_U(fake.drains, 0u);

    /* The samples so far: two (one drained by the report itself). */
    urdos_bench_stats_add(&bench.stats, 1500u, 2500u, 2u, 1u);
    n = bench_run(report, sizeof(report), answer);
    CHECK_EQ_U(n, URDOS_BENCH_REPORT_LEN + 2u);
    CHECK_EQ_U(sw_of(answer, n), 0x9000u);
    CHECK_EQ_U(answer[0], URDOS_BENCH_FORMAT);
    CHECK_EQ_U(answer[1], 0u);
    CHECK_EQ_U(get16(&answer[2]), urdos_bench_mv(1500u, 3u, 1u));
    CHECK_EQ_U(get16(&answer[4]), (urdos_bench_mv(1500u, 3u, 1u) + urdos_bench_mv(1800u, 3u, 1u)) / 2u);
    CHECK_EQ_U(get16(&answer[6]), urdos_bench_mv(1800u, 3u, 1u));
    CHECK_EQ_U(get16(&answer[8]), urdos_bench_mv(2500u, 2u, 1u));
    CHECK_EQ_U(get16(&answer[10]), (urdos_bench_mv(2500u, 2u, 1u) + urdos_bench_mv(3000u, 2u, 1u)) / 2u);
    CHECK_EQ_U(get16(&answer[12]), urdos_bench_mv(3000u, 2u, 1u));
    CHECK_EQ_U(get32(&answer[14]), 2u);
    CHECK_EQ_U(get32(&answer[18]), 0x00010000u);
    CHECK_EQ_U(get32(&answer[22]), 0x000000B1u);
    CHECK_EQ_U(get16(&answer[26]), 3u);
    CHECK_EQ_U(get32(&answer[28]), 123456u);
    CHECK_EQ_U(get32(&answer[32]), 150000000u);
    CHECK_EQ_U(get32(&answer[36]), 0u);
    CHECK_EQ_U(get32(&answer[62]), 1234u);
    CHECK_EQ_U(fake.holds, 2u);
    CHECK(!fake.held);

    /* Reading cleared them: the next report has none of its own but the one its drain took. */
    fake.vsys_raw = 1900u;
    n = bench_run(report, sizeof(report), answer);
    CHECK_EQ_U(get32(&answer[14]), 1u);
    CHECK_EQ_U(get16(&answer[2]), urdos_bench_mv(1900u, 3u, 1u));
    CHECK_EQ_U(get16(&answer[6]), urdos_bench_mv(1900u, 3u, 1u));

    /* With no sample at all: the flag and zeros. */
    port.drain = NULL;
    n = bench_run(report, sizeof(report), answer);
    CHECK_EQ_U(sw_of(answer, n), 0x9000u);
    CHECK_EQ_U(answer[1], URDOS_BENCH_FLAG_NO_SAMPLES);
    CHECK_EQ_U(get16(&answer[2]), 0u);
    CHECK_EQ_U(get16(&answer[4]), 0u);
    CHECK_EQ_U(get16(&answer[6]), 0u);
    CHECK_EQ_U(get16(&answer[8]), 0u);
    CHECK_EQ_U(get32(&answer[14]), 0u);
    port.drain = fake_drain;

    /* The flags, one at a time. */
    fake.facts.vbus = true;
    n = bench_run(report, sizeof(report), answer);
    CHECK_EQ_U(answer[1], URDOS_BENCH_FLAG_VBUS);
    fake.facts.vbus = false;
    fake.facts.simulated = true;
    n = bench_run(report, sizeof(report), answer);
    CHECK_EQ_U(answer[1], URDOS_BENCH_FLAG_SIMULATED);
    fake.facts.simulated = false;
    fake.facts.count_restarted = true;
    n = bench_run(report, sizeof(report), answer);
    CHECK_EQ_U(answer[1], URDOS_BENCH_FLAG_COUNT_RESTARTED);
    fake.facts.count_restarted = false;
    fake.facts.atr_from_arm = true;
    n = bench_run(report, sizeof(report), answer);
    CHECK_EQ_U(answer[1], URDOS_BENCH_FLAG_ATR_FROM_ARM);
    fake.facts.atr_from_arm = false;
    bench.stats.lost = true;
    n = bench_run(report, sizeof(report), answer);
    CHECK_EQ_U(answer[1], URDOS_BENCH_FLAG_LOST);
    n = bench_run(report, sizeof(report), answer);
    CHECK_EQ_U(answer[1], 0u);
    fake.c1_raw = URDOS_BENCH_ADC_TOP;
    n = bench_run(report, sizeof(report), answer);
    CHECK_EQ_U(answer[1], URDOS_BENCH_FLAG_C1_CLIPPED);
    fake.c1_raw = 3000u;
    n = bench_run(report, sizeof(report), answer);
    CHECK_EQ_U(answer[1], 0u);

    /* Every command counted, and sampled while it runs. */
    urdos_bench_command_begin(&bench);
    CHECK(fake.sampling);
    urdos_bench_command_end(&bench);
    CHECK(!fake.sampling);
    urdos_bench_command_begin(&bench);
    urdos_bench_command_end(&bench);
    CHECK_EQ_U(fake.sampling_on, 2u);
    CHECK_EQ_U(fake.sampling_off, 2u);
    n = bench_run(report, sizeof(report), answer);
    CHECK_EQ_U(get32(&answer[36]), 2u);
    urdos_bench_command_begin(NULL);
    urdos_bench_command_end(NULL);
}

static void test_load(void)
{
    static const uint8_t report[] = { URDOS_BENCH_CLA, URDOS_BENCH_INS, URDOS_BENCH_P1, URDOS_BENCH_P2_REPORT, URDOS_BENCH_REPORT_LEN };
    uint8_t load[] = { URDOS_BENCH_CLA, URDOS_BENCH_INS, URDOS_BENCH_P1, URDOS_BENCH_P2_LOAD, 2u, 0u, 0u };
    uint8_t answer[URDOS_BENCH_REPORT_LEN + 2u];
    urdos_bench again;
    unsigned long sequence;
    unsigned s;
    unsigned last;
    size_t n;

    fake_reset();
    /* Lc other than '02', or an Le: '67 00'. */
    load[4] = 1u;
    n = bench_run(load, 6u, answer);
    CHECK_EQ_U(sw_of(answer, n), 0x6700u);
    load[4] = 2u;
    n = bench_run(load, 6u, answer);
    CHECK_EQ_U(sw_of(answer, n), 0x6700u);
    n = bench_run(load, 8u, answer);
    CHECK_EQ_U(sw_of(answer, n), 0x6700u);
    n = bench_run(load, 5u, answer);
    CHECK_EQ_U(sw_of(answer, n), 0x6700u);
    /* 0 ms and 2001 ms: '6A 80'; nothing touched. */
    n = bench_run(load, sizeof(load), answer);
    CHECK_EQ_U(sw_of(answer, n), 0x6A80u);
    load[5] = 0x07u;
    load[6] = 0xD1u;
    n = bench_run(load, sizeof(load), answer);
    CHECK_EQ_U(sw_of(answer, n), 0x6A80u);
    CHECK_EQ_U(fake.erases + fake.programs, 0u);
    CHECK_EQ_U(fake.now, 0u);
    /* 2000 ms is the most. */
    load[5] = 0x07u;
    load[6] = 0xD0u;
    fake.step = 50000u;
    n = bench_run(load, sizeof(load), answer);
    CHECK_EQ_U(sw_of(answer, n), 0x9000u);
    CHECK(fake.erases > 0u);
    CHECK(bench.last.ms >= 2000u && bench.last.ms <= 2100u);

    /* Time up right after an erase: the sector still gets its stamp (its first page), or a start would lose its place. */
    fake_reset();
    fake.step = 40000u;
    load[5] = 0u;
    load[6] = 60u;
    n = bench_run(load, sizeof(load), answer);
    CHECK_EQ_U(sw_of(answer, n), 0x9000u);
    CHECK_EQ_U(fake.erases, 1u);
    CHECK_EQ_U(fake.programs, 1u);
    CHECK_EQ_U(get32(&fake.flash[0]), 1u);

    /* A load of 40 ms, a millisecond a call of the clock: erases and programs in the area only, and at least one signature. */
    fake_reset();
    fake.second = true;
    load[5] = 0u;
    load[6] = 40u;
    n = bench_run(load, sizeof(load), answer);
    CHECK_EQ_U(n, 2u);
    CHECK_EQ_U(sw_of(answer, n), 0x9000u);
    CHECK_EQ_U(fake.outside, 0u);
    CHECK_EQ_U(fake.violations, 0u);
    CHECK(fake.erases >= 1u);
    CHECK_EQ_U(bench.last.erases, fake.erases);
    CHECK_EQ_U(bench.last.programs, fake.programs);
    CHECK(bench.last.signs[0] >= 1u);
    CHECK_EQ_U(bench.last.signs[1], 7u);
    CHECK_EQ_U(bench.last.sign_failures, 1u);
    CHECK(!bench.last.cut);
    CHECK(bench.last.ms >= 40u);
    CHECK(fake.second_until > 0u && fake.second_until <= fake.now);
    CHECK(fake.drains >= fake.erases + fake.programs);
    /* Each erased sector carries the area's sequence in its first four octets, the pages after it all bits programmed. */
    CHECK_EQ_U(bench.sequence, fake.erases);
    CHECK_EQ_U(get32(&fake.flash[0]), 1u);
    if (fake.programs >= 2u) {
        CHECK_EQ_U(fake.flash[4], 0u);
        CHECK_EQ_U(fake.flash[PAGE], 0u);
    }
    n = bench_run(report, sizeof(report), answer);
    CHECK_EQ_U(get32(&answer[40]), bench.last.ms);
    CHECK_EQ_U(get32(&answer[44]), bench.last.signs[0]);
    CHECK_EQ_U(get32(&answer[48]), 7u);
    CHECK_EQ_U(get16(&answer[52]), 1u);
    CHECK_EQ_U(get16(&answer[54]), fake.erases);
    CHECK_EQ_U(get16(&answer[56]), fake.programs);
    CHECK_EQ_U(get32(&answer[58]), fake.erases);
    CHECK_EQ_U(answer[1] & URDOS_BENCH_FLAG_LOAD_CUT, 0u);

    /* Loads go round the area: more erases than sectors, the sequence counting on, the sector after the last erased next. */
    fake.step = 300u;
    for (s = 0u; s < 3u; s++) {
        n = bench_run(load, sizeof(load), answer);
        CHECK_EQ_U(sw_of(answer, n), 0x9000u);
    }
    CHECK(fake.erases > AREA_SECTORS);
    CHECK_EQ_U(bench.sequence, fake.erases);
    CHECK_EQ_U(fake.outside, 0u);
    CHECK_EQ_U(fake.violations, 0u);
    CHECK_EQ_U(bench.next_sector, fake.erases % AREA_SECTORS);

    /*
     * After a start (a new bench on the same flash) the first load finds where the last stopped: a load of one erase takes
     * the sector after the one with the highest stamp, and stamps it with the next number.
     */
    sequence = bench.sequence;
    last = AREA_SECTORS;
    for (s = 0u; s < AREA_SECTORS; s++) {
        if (get32(&fake.flash[s * SECTOR]) == sequence) {
            last = s;
        }
    }
    CHECK(last < AREA_SECTORS);
    urdos_bench_init(&again, &port);
    CHECK(!again.placed);
    bench = again;
    fake.step = 40000u;
    load[6] = 60u;
    n = bench_run(load, sizeof(load), answer);
    load[6] = 40u;
    CHECK_EQ_U(sw_of(answer, n), 0x9000u);
    CHECK(bench.placed);
    CHECK_EQ_U(bench.last.erases, 1u);
    CHECK_EQ_U(bench.sequence, sequence + 1u);
    CHECK_EQ_U(get32(&fake.flash[((last + 1u) % AREA_SECTORS) * SECTOR]), sequence + 1u);
    CHECK_EQ_U(bench.next_sector, (last + 2u) % AREA_SECTORS);
    /* And a longer one goes on from there. */
    fake.step = 300u;
    sequence = bench.sequence;
    n = bench_run(load, sizeof(load), answer);
    CHECK_EQ_U(sw_of(answer, n), 0x9000u);
    CHECK_EQ_U(bench.sequence, sequence + bench.last.erases);
    for (s = 0u; s < AREA_SECTORS; s++) {
        unsigned long stamp = get32(&fake.flash[s * SECTOR]);

        CHECK(stamp != 0xFFFFFFFFul && stamp <= bench.sequence);
        if (stamp == bench.sequence) {
            CHECK_EQ_U((s + 1u) % AREA_SECTORS, bench.next_sector);
        }
    }

    /* An erase the flash refuses cuts the load: '90 00' and the flag in the next report. */
    fake.refuse_erase = true;
    n = bench_run(load, sizeof(load), answer);
    CHECK_EQ_U(sw_of(answer, n), 0x9000u);
    CHECK(bench.last.cut);
    CHECK_EQ_U(bench.last.erases, 0u);
    n = bench_run(report, sizeof(report), answer);
    CHECK((answer[1] & URDOS_BENCH_FLAG_LOAD_CUT) != 0u);
    fake.refuse_erase = false;

    /* An area that leaves the flash the port knows: the port's read is refused, the load cut, nothing written. */
    fake_reset();
    area.offset = AREA_OFFSET + SECTOR;
    n = bench_run(load, sizeof(load), answer);
    CHECK_EQ_U(sw_of(answer, n), 0x9000u);
    CHECK(bench.last.cut);
    CHECK_EQ_U(fake.erases + fake.programs, 0u);
    area.offset = AREA_OFFSET;

    /*
     * An area off a sector's boundary, on a port that reads it: the load's own check refuses the first erase before the
     * port is asked (the port would count an unaligned erase as outside), and the load is cut.
     */
    fake_reset();
    area.offset = AREA_OFFSET + PAGE;
    area.size = 2u * SECTOR;
    n = bench_run(load, sizeof(load), answer);
    CHECK_EQ_U(sw_of(answer, n), 0x9000u);
    CHECK(bench.last.cut);
    CHECK_EQ_U(fake.outside, 0u);
    CHECK_EQ_U(fake.erases + fake.programs, 0u);
    area.offset = AREA_OFFSET;
    area.size = AREA_SECTORS * SECTOR;

    /* A port without a flash: '6F 00'. */
    fake_reset();
    port.erase = NULL;
    n = bench_run(load, sizeof(load), answer);
    CHECK_EQ_U(sw_of(answer, n), 0x6F00u);
    port.erase = fake_erase;
    /* One without a second core runs the load on one. */
    port.second_start = NULL;
    n = bench_run(load, sizeof(load), answer);
    CHECK_EQ_U(sw_of(answer, n), 0x9000u);
    CHECK_EQ_U(bench.last.signs[1], 0u);
    port.second_start = fake_second_start;
}

static void test_signer(void)
{
    urdos_bench_signer a;
    urdos_bench_signer b;

    urdos_bench_signer_init(&a, 0u);
    urdos_bench_signer_init(&b, 1u);
    CHECK(a.state != b.state);
    CHECK(urdos_bench_sign(&a));
    CHECK(urdos_bench_sign(&a));
    CHECK_EQ_U(a.count, 2u);
    CHECK(urdos_bench_sign(&b));
    CHECK_EQ_U(b.count, 1u);
}

/* ---- the command through the card ---- */

static void test_through_card(void)
{
    static const uint8_t report[] = { URDOS_BENCH_CLA, URDOS_BENCH_INS, URDOS_BENCH_P1, URDOS_BENCH_P2_REPORT, URDOS_BENCH_REPORT_LEN };
    static const uint8_t load[] = { URDOS_BENCH_CLA, URDOS_BENCH_INS, URDOS_BENCH_P1, URDOS_BENCH_P2_LOAD, 2u, 0u, 20u };
    unsigned long ops;
    unsigned sw;

    fresh_on(TEST_ON_STORE_PAGE, 0u);
    fake_reset();
#if URDOS_BENCH_POWER
    {
        static urdos_t0 t0;
        static uint8_t sent[URDOS_T0_SEND_MAX];
        uint8_t atr[URDOS_ATR_MAX];
        bool speed = false;
        size_t n = 0u;
        size_t i;
        unsigned long commands;

        card.bench = &bench;
        ops = card_flash.ops;
        sw = run(report, sizeof(report));
        CHECK_EQ_U(sw, 0x9000u);
        CHECK_EQ_U(out_len, URDOS_BENCH_REPORT_LEN + 2u);
        CHECK_EQ_U(out[0], URDOS_BENCH_FORMAT);
        /* The report counted itself, and was sampled while it ran. */
        CHECK_EQ_U(get32(&out[36]), 1u);
        CHECK_EQ_U(fake.sampling_on, 1u);
        CHECK_EQ_U(fake.sampling_off, 1u);
        sw = run(load, sizeof(load));
        CHECK_EQ_U(sw, 0x9000u);
        CHECK(fake.erases >= 1u && fake.outside == 0u);
        /* Another P1 under the class is the card's: '6E 00'; and the card's own commands still count. */
        sw = RUN(URDOS_BENCH_CLA, URDOS_BENCH_INS, 0x00, URDOS_BENCH_P2_REPORT, URDOS_BENCH_REPORT_LEN);
        CHECK_EQ_U(sw, 0x6E00u);
        sw = RUN(0x80, 0xF2, 0x00, 0x0C, 0x00);
        CHECK_EQ_U(sw, 0x9000u);
        sw = run(report, sizeof(report));
        CHECK_EQ_U(get32(&out[36]), 5u);
        /* Neither command touched the card's store: no program, no erase. */
        CHECK_EQ_U(card_flash.ops, ops);
        /* UX-92: P2 '03' runs the card's self-test, its report the data; the store untouched. */
        {
            static const uint8_t self_test[5] = { URDOS_BENCH_CLA, URDOS_BENCH_INS, URDOS_BENCH_P1, URDOS_BENCH_P2_SELF_TEST,
                                                  URDOS_SELFTEST_ENCODED_MAX };
            urdos_selftest_report r;

            sw = run(self_test, sizeof(self_test));
            CHECK_EQ_U(sw, 0x9000u);
            CHECK_EQ_U(out_len, URDOS_SELFTEST_ENCODED_MAX + 2u);
            CHECK(urdos_selftest_decode(out, out_len - 2u, &r) && r.count == URDOS_SELFTEST_COUNT && r.result[URDOS_SELFTEST_AES128] == URDOS_SELFTEST_PASS);
            CHECK(urdos_card_p3_is_le(&card, self_test));
            CHECK_EQ_U(card_flash.ops, ops);
        }

        /* Over T = 0: the report's P3 is Le (its data at once), the load's Lc (the INS as procedure byte, then the data). */
        CHECK(urdos_card_p3_is_le(&card, report));
        CHECK(!urdos_card_p3_is_le(&card, load));
        (void)urdos_t0_activate(&t0, &card, true, atr, sizeof(atr));
        card.bench = &bench;
        commands = bench.commands;
        for (i = 0u; i < 5u && n == 0u; i++) {
            n = urdos_t0_take(&t0, load[i], sent, sizeof(sent), &speed);
        }
        CHECK_EQ_U(i, 5u);
        CHECK_EQ_U(n, 1u);
        CHECK_EQ_U(sent[0], URDOS_BENCH_INS);
        n = urdos_t0_take(&t0, load[5], sent, sizeof(sent), &speed);
        CHECK_EQ_U(n, 0u);
        n = urdos_t0_take(&t0, load[6], sent, sizeof(sent), &speed);
        CHECK_EQ_U(n, 2u);
        CHECK(n == 2u && sent[0] == 0x90u && sent[1] == 0x00u);
        n = 0u;
        for (i = 0u; i < 5u && n == 0u; i++) {
            n = urdos_t0_take(&t0, report[i], sent, sizeof(sent), &speed);
        }
        CHECK_EQ_U(n, 1u + URDOS_BENCH_REPORT_LEN + 2u);
        CHECK(n >= 3u && sent[0] == URDOS_BENCH_INS && sent[1] == URDOS_BENCH_FORMAT && sent[n - 2u] == 0x90u && sent[n - 1u] == 0x00u);
        CHECK_EQ_U(bench.commands, commands + 2u);
        CHECK_EQ_U(card_flash.ops, ops);

        /* A card without its bench (the port gave none) answers the class as any other. */
        card.bench = NULL;
        sw = run(report, sizeof(report));
        CHECK_EQ_U(sw, 0x6E00u);
    }
#else
    /* The build without the option: the class is one the card has no row for, whatever the header. */
    ops = card_flash.ops;
    card.bench = &bench;
    sw = run(report, sizeof(report));
    CHECK_EQ_U(sw, 0x6E00u);
    sw = run(load, sizeof(load));
    CHECK_EQ_U(sw, 0x6E00u);
    CHECK(urdos_card_p3_is_le(&card, load));
    CHECK_EQ_U(fake.erases + fake.programs + fake.sampling_on, 0u);
    CHECK_EQ_U(bench.commands, 0u);
    CHECK_EQ_U(card_flash.ops, ops);
    card.bench = NULL;
#endif
}

void test_bench_power(void); /* tests/test_main.c */
void test_bench_power(void)
{
    test_coding();
    test_samples();
    test_area();
    test_board_map();
    test_report();
    test_load();
    test_signer();
    test_through_card();
}
