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

/* UrdOS: the power bench command (urdos/bench_power.h, register page UX-57). */
#include "urdos/bench_power.h"

#include <string.h>

#include "urdos/crypto_ext.h"
#include "urdos/selftest.h"

/*
 * The load's key: a public test constant, never a secret (every signature is thrown away). 0x42 repeated is below the
 * order of secp256r1 (SEC 2 v2 section 2.4.2: n begins 'FFFFFFFF 00000000'), so it is a private key in 1 to n - 1.
 */
static const uint8_t BENCH_KEY[URDOS_EC_FIELD] = {
    0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u,
    0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u, 0x42u,
};

/* A page of the load: all bits programmed (the most a page program draws), the area's sequence in the sector's first four. */
#define PAGE_MAX 256u

static void put16(uint8_t *at, uint32_t value)
{
    at[0] = (uint8_t)(value >> 8);
    at[1] = (uint8_t)value;
}

static void put32(uint8_t *at, uint32_t value)
{
    at[0] = (uint8_t)(value >> 24);
    at[1] = (uint8_t)(value >> 16);
    at[2] = (uint8_t)(value >> 8);
    at[3] = (uint8_t)value;
}

static size_t answer(uint8_t *out, size_t at, urdos_sw sw)
{
    out[at] = (uint8_t)(sw >> 8);
    out[at + 1u] = (uint8_t)sw;
    return at + 2u;
}

void urdos_bench_init(urdos_bench *bench, const urdos_bench_port *port)
{
    memset(bench, 0, sizeof(*bench));
    bench->port = port;
    urdos_bench_stats_clear(&bench->stats);
}

uint16_t urdos_bench_mv(uint16_t raw, uint32_t num, uint32_t den)
{
    uint64_t mv;

    if (den == 0u) {
        return 0u;
    }
    /* RP2350 datasheet clause 12.4: 12 bits, the reading a fraction of 4096 of the reference. */
    mv = (uint64_t)raw * URDOS_BENCH_ADC_REF_MV * num / (4096u * (uint64_t)den);
    return (mv > 0xFFFFu) ? 0xFFFFu : (uint16_t)mv;
}

static void channel_clear(urdos_bench_channel *channel)
{
    channel->min = 0xFFFFu;
    channel->max = 0u;
    channel->sum = 0u;
    channel->count = 0u;
}

void urdos_bench_stats_clear(urdos_bench_stats *stats)
{
    channel_clear(&stats->vsys);
    channel_clear(&stats->c1);
    stats->lost = false;
    stats->c1_clipped = false;
}

static void channel_add(urdos_bench_channel *channel, uint16_t mv)
{
    if (mv < channel->min) {
        channel->min = mv;
    }
    if (mv > channel->max) {
        channel->max = mv;
    }
    channel->sum += mv;
    channel->count++;
}

void urdos_bench_stats_add(urdos_bench_stats *stats, uint16_t vsys_raw, uint16_t c1_raw, uint32_t c1_num, uint32_t c1_den)
{
    /* Pico 2 datasheet section 5.4 (p16): VSYS divided by three onto ADC channel 3. */
    channel_add(&stats->vsys, urdos_bench_mv(vsys_raw, 3u, 1u));
    channel_add(&stats->c1, urdos_bench_mv(c1_raw, c1_num, c1_den));
    if (c1_raw >= URDOS_BENCH_ADC_TOP) {
        stats->c1_clipped = true;
    }
}

bool urdos_bench_in_area(const urdos_bench_area *area, uint32_t offset, uint32_t len)
{
    uint32_t unit;

    if (area == NULL || area->sector == 0u || area->page == 0u || area->size == 0u || area->size % area->sector != 0u ||
        area->offset % area->sector != 0u) {
        return false;
    }
    if (len > area->size) {
        return false;
    }
    if (len == area->sector) {
        unit = area->sector;
    } else if (len == area->page) {
        unit = area->page;
    } else {
        return false;
    }
    /* Inside [offset, offset + size) of the area, whole, and on its unit's boundary. */
    return offset >= area->offset && offset - area->offset <= area->size - len && offset % unit == 0u;
}

void urdos_bench_command_begin(urdos_bench *bench)
{
    if (bench == NULL || bench->port == NULL) {
        return;
    }
    bench->commands++;
    if (bench->port->sampling != NULL) {
        bench->port->sampling(bench->port->ctx, true);
    }
}

void urdos_bench_command_end(urdos_bench *bench)
{
    if (bench == NULL || bench->port == NULL) {
        return;
    }
    if (bench->port->sampling != NULL) {
        bench->port->sampling(bench->port->ctx, false);
    }
}

bool urdos_bench_claims(const urdos_bench *bench, const uint8_t *apdu, size_t len)
{
    return bench != NULL && bench->port != NULL && apdu != NULL && len >= 4u && apdu[0] == URDOS_BENCH_CLA &&
           apdu[1] == URDOS_BENCH_INS && apdu[2] == URDOS_BENCH_P1;
}

bool urdos_bench_p3_is_le(const uint8_t header[5])
{
    return header[3] != URDOS_BENCH_P2_LOAD;
}

static uint16_t mean_of(const urdos_bench_channel *channel)
{
    if (channel->count == 0u) {
        return 0u;
    }
    return (uint16_t)(channel->sum / channel->count);
}

void urdos_bench_report(urdos_bench *bench, uint8_t out[URDOS_BENCH_REPORT_LEN])
{
    const urdos_bench_port *port = bench->port;
    urdos_bench_facts facts;
    urdos_bench_stats seen;
    uint8_t flags = 0u;

    memset(&facts, 0, sizeof(facts));
    if (port->drain != NULL) {
        port->drain(port->ctx);
    }
    if (port->facts != NULL) {
        port->facts(port->ctx, &facts);
    }
    /* Read and cleared in one hold: a sample the port takes meanwhile goes into the next report. */
    if (port->hold != NULL) {
        port->hold(port->ctx, true);
    }
    seen = bench->stats;
    urdos_bench_stats_clear(&bench->stats);
    if (port->hold != NULL) {
        port->hold(port->ctx, false);
    }
    if (facts.vbus) {
        flags |= URDOS_BENCH_FLAG_VBUS;
    }
    if (seen.lost) {
        flags |= URDOS_BENCH_FLAG_LOST;
    }
    if (seen.c1_clipped) {
        flags |= URDOS_BENCH_FLAG_C1_CLIPPED;
    }
    if (facts.count_restarted) {
        flags |= URDOS_BENCH_FLAG_COUNT_RESTARTED;
    }
    if (facts.simulated) {
        flags |= URDOS_BENCH_FLAG_SIMULATED;
    }
    if (seen.vsys.count == 0u) {
        flags |= URDOS_BENCH_FLAG_NO_SAMPLES;
        seen.vsys.min = 0u;
        seen.c1.min = 0u;
    }
    if (bench->last.cut) {
        flags |= URDOS_BENCH_FLAG_LOAD_CUT;
    }
    if (facts.atr_from_arm) {
        flags |= URDOS_BENCH_FLAG_ATR_FROM_ARM;
    }
    memset(out, 0, URDOS_BENCH_REPORT_LEN);
    out[0] = URDOS_BENCH_FORMAT;
    out[1] = flags;
    put16(&out[2], seen.vsys.min);
    put16(&out[4], mean_of(&seen.vsys));
    put16(&out[6], seen.vsys.max);
    put16(&out[8], seen.c1.min);
    put16(&out[10], mean_of(&seen.c1));
    put16(&out[12], seen.c1.max);
    put32(&out[14], seen.vsys.count);
    put32(&out[18], facts.chip_reset);
    put32(&out[22], facts.bod);
    put16(&out[26], facts.brownouts);
    put32(&out[28], facts.uptime_ms);
    put32(&out[32], facts.clk_sys_hz);
    put32(&out[36], bench->commands);
    put32(&out[40], bench->last.ms);
    put32(&out[44], bench->last.signs[0]);
    put32(&out[48], bench->last.signs[1]);
    put16(&out[52], bench->last.sign_failures);
    put16(&out[54], bench->last.erases);
    put16(&out[56], bench->last.programs);
    put32(&out[58], bench->sequence);
    put32(&out[62], facts.rst_to_atr_us);
}

/* ---- the signer ---- */

static bool signer_bytes(void *context, uint8_t *out, size_t len)
{
    urdos_bench_signer *signer = context;
    size_t i;

    /* xorshift64* (Marsaglia's xorshift with Vigna's multiplier): a load's nonces, not the card's random numbers. */
    for (i = 0u; i < len; i++) {
        signer->state ^= signer->state >> 12;
        signer->state ^= signer->state << 25;
        signer->state ^= signer->state >> 27;
        out[i] = (uint8_t)((signer->state * 0x2545F4914F6CDD1Dull) >> 56);
    }
    return true;
}

void urdos_bench_signer_init(urdos_bench_signer *signer, uint32_t which)
{
    signer->state = 0x9E3779B97F4A7C15ull ^ ((uint64_t)(which + 1u) * 0xD1B54A32D192ED03ull);
    signer->count = 0u;
}

bool urdos_bench_sign(urdos_bench_signer *signer)
{
    uint8_t hash[32];
    uint8_t signature[URDOS_EC_SIGNATURE_MAX];
    size_t signature_len = 0u;
    size_t i;
    bool ok;

    for (i = 0u; i < sizeof(hash); i++) {
        hash[i] = (uint8_t)(signer->count + i);
    }
    signer->count++;
    ok = urdos_ec_sign(URDOS_EC_SECP256R1, BENCH_KEY, hash, sizeof(hash), signer_bytes, signer, signature, &signature_len);
    return ok && signature_len > 8u;
}

/* ---- the load ---- */

static uint32_t sectors_of(const urdos_bench_area *area)
{
    return area->size / area->sector;
}

/*
 * The first load after a start finds where the last one stopped: the sector with the highest sequence in its first four
 * octets (an erased sector reads 'FFFFFFFF' and counts as none), the next one after it. So the erases go round the area
 * across starts, and the sequence is the count of the area's erases since it was first used.
 */
static bool place(urdos_bench *bench)
{
    const urdos_bench_port *port = bench->port;
    const urdos_bench_area *area = port->area;
    uint32_t sectors = sectors_of(area);
    uint32_t s;
    bool found = false;

    bench->sequence = 0u;
    bench->next_sector = 0u;
    for (s = 0u; s < sectors; s++) {
        uint8_t stamp[4];
        uint32_t value;

        if (!port->read(port->ctx, area->offset + s * area->sector, stamp, sizeof(stamp))) {
            return false;
        }
        value = ((uint32_t)stamp[0] << 24) | ((uint32_t)stamp[1] << 16) | ((uint32_t)stamp[2] << 8) | stamp[3];
        if (value != 0xFFFFFFFFu && (!found || value > bench->sequence)) {
            found = true;
            bench->sequence = value;
            bench->next_sector = (s + 1u) % sectors;
        }
    }
    bench->placed = true;
    return true;
}

static bool before(const urdos_bench_port *port, uint64_t until)
{
    return port->now_us(port->ctx) < until;
}

static void drain(const urdos_bench_port *port)
{
    if (port->drain != NULL) {
        port->drain(port->ctx);
    }
}

/* One sector of the area: erased, then its pages programmed while there is time. False: the load is cut. */
static bool one_sector(urdos_bench *bench, uint64_t until)
{
    const urdos_bench_port *port = bench->port;
    const urdos_bench_area *area = port->area;
    uint8_t page[PAGE_MAX];
    uint32_t offset = area->offset + bench->next_sector * area->sector;
    uint32_t at;

    if (!urdos_bench_in_area(area, offset, area->sector) || !port->erase(port->ctx, offset)) {
        return false;
    }
    bench->last.erases++;
    bench->sequence++;
    drain(port);
    memset(page, 0, sizeof(page));
    put32(page, bench->sequence);
    /* The first page always: an erased sector without its stamp would lose its place in the sequence across a start. */
    for (at = 0u; at < area->sector && (at == 0u || before(port, until)); at += area->page) {
        if (!urdos_bench_in_area(area, offset + at, area->page) || !port->program(port->ctx, offset + at, page, area->page)) {
            return false;
        }
        bench->last.programs++;
        drain(port);
        memset(page, 0, sizeof(page));
    }
    bench->next_sector = (bench->next_sector + 1u) % sectors_of(area);
    return true;
}

urdos_sw urdos_bench_run_load(urdos_bench *bench, uint32_t ms)
{
    const urdos_bench_port *port = bench->port;
    urdos_bench_signer signer;
    uint64_t start;
    uint64_t until;
    bool second = false;

    if (ms == 0u || ms > URDOS_BENCH_LOAD_MS_MAX) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (port->now_us == NULL || port->read == NULL || port->erase == NULL || port->program == NULL || port->area == NULL ||
        port->area->page > PAGE_MAX || sectors_of(port->area) == 0u) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    memset(&bench->last, 0, sizeof(bench->last));
    if (!bench->placed && !place(bench)) {
        bench->last.cut = true;
        return URDOS_SW_OK;
    }
    start = port->now_us(port->ctx);
    until = start + (uint64_t)ms * 1000u;
    if (port->second_start != NULL) {
        second = port->second_start(port->ctx, until);
    }
    urdos_bench_signer_init(&signer, 0u);
    while (before(port, until)) {
        if (!one_sector(bench, until)) {
            bench->last.cut = true;
            break;
        }
        if (!before(port, until)) {
            break;
        }
        if (urdos_bench_sign(&signer)) {
            bench->last.signs[0]++;
        } else {
            bench->last.sign_failures++;
        }
        drain(port);
    }
    if (second && port->second_wait != NULL) {
        uint16_t failures = 0u;

        port->second_wait(port->ctx, &bench->last.signs[1], &failures);
        bench->last.sign_failures = (uint16_t)(bench->last.sign_failures + failures);
    }
    drain(port);
    bench->last.ms = (uint32_t)((port->now_us(port->ctx) - start) / 1000u);
    return URDOS_SW_OK;
}

size_t urdos_bench_self_test(struct urdos_card *card, const uint8_t *apdu, size_t len, uint8_t *out, size_t cap)
{
    urdos_selftest_report report;
    size_t n;

    if (cap < URDOS_SELFTEST_ENCODED_MAX + 2u) {
        return 0u;
    }
    /* Case 2, as the report of P2 '01': Le the report's length. */
    if (len > 5u) {
        return answer(out, 0u, URDOS_SW_WRONG_LENGTH);
    }
    if (len < 5u || apdu[4] != URDOS_SELFTEST_ENCODED_MAX) {
        return answer(out, 0u, URDOS_SW_REPEAT_WITH_LE(URDOS_SELFTEST_ENCODED_MAX));
    }
    (void)urdos_selftest_run(card, URDOS_SELFTEST_ALL, &urdos_selftest_builtin, &report);
    n = urdos_selftest_encode(&report, out, cap - 2u);
    return answer(out, n, URDOS_SW_OK);
}

size_t urdos_bench_apdu(urdos_bench *bench, const uint8_t *apdu, size_t len, uint8_t *out, size_t cap)
{
    if (cap < URDOS_BENCH_REPORT_LEN + 2u) {
        return 0u;
    }
    if (apdu[3] == URDOS_BENCH_P2_REPORT) {
        /* Case 2: Le has to be the report's length ('00' and a header alone are 256 and none: '6C 42'). */
        if (len > 5u) {
            return answer(out, 0u, URDOS_SW_WRONG_LENGTH);
        }
        if (len < 5u || apdu[4] != URDOS_BENCH_REPORT_LEN) {
            return answer(out, 0u, URDOS_SW_REPEAT_WITH_LE(URDOS_BENCH_REPORT_LEN));
        }
        urdos_bench_report(bench, out);
        return answer(out, URDOS_BENCH_REPORT_LEN, URDOS_SW_OK);
    }
    if (apdu[3] == URDOS_BENCH_P2_LOAD) {
        /* Case 3: Lc '02' and the length in milliseconds; no Le. */
        if (len != 5u + URDOS_BENCH_LOAD_LC || apdu[4] != URDOS_BENCH_LOAD_LC) {
            return answer(out, 0u, URDOS_SW_WRONG_LENGTH);
        }
        return answer(out, 0u, urdos_bench_run_load(bench, ((uint32_t)apdu[5] << 8) | apdu[6]));
    }
    return answer(out, 0u, URDOS_SW_INCORRECT_P1P2);
}
