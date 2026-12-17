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
 * UrdOS: the power bench command (register page UX-57, site-docs/register/ux-57-power-bench-command.md).
 *
 * A build of the bench (meson option bench_power, CMake URDOS_BENCH_POWER on the Pico 2; off in every release build and
 * the gate checks it there) answers one command of its own beside the card: a report of the board's supply as the board
 * sees it, and a load of a given length that keeps both cores and the flash busy. The command's class is outside every
 * class TS 102 221 v18.4 clause 10.1.1 (Tables 10.3 and 10.4a: b5 always 0) and GPCS v2.4 clause 11.1.4 (Tables 11-11 and
 * 11-12: b7 b6 '00' or b7 '1', b5 0 but for chaining) give, so no card of those documents meets it; a build without the
 * bench answers it '6E 00' as any class it does not have.
 *
 * The logic is here and is the same for every port; what it reads and drives is the port's (urdos_bench_port): the Pico 2
 * its ADC, POWMAN and flash (ports/pico2/bench.c), urdos-host fixed and simulated values (ports/host/bench.c). The unit
 * tests build this file in every build (tests/test_bench_power.c), so that its faults are found by the default build's
 * tests; the card takes the command only in a build with the option (core/src/card.c).
 */
#ifndef URDOS_BENCH_POWER_H
#define URDOS_BENCH_POWER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/sw.h"

/* The command's header: CLA 'BE' (b8 b7 b6 b5 = 1011), INS 'BE' (not '6X' or '9X', which TS 102 221 v18.4 clause 7.2.2.3,
 * Tables 7.1 and 7.2, gives the procedure and status bytes), P1 'B5'; P2 says which of the two. Any other P1 under the
 * class is the card's, which answers '6E 00'. */
#define URDOS_BENCH_CLA 0xBEu
#define URDOS_BENCH_INS 0xBEu
#define URDOS_BENCH_P1 0xB5u
#define URDOS_BENCH_P2_REPORT 0x01u
#define URDOS_BENCH_P2_LOAD 0x02u
/* Register page UX-92: the card's self-test (urdos/selftest.h), its report as data (case 2). */
#define URDOS_BENCH_P2_SELF_TEST 0x03u

/* The load's length: 1 to 2000 ms, two octets in the data (Lc '02'), so that a terminal's waiting time holds with the
 * NULL procedure bytes the Pico 2's contacts send while a command runs (ports/pico2/contact.c null_tick). */
#define URDOS_BENCH_LOAD_MS_MAX 2000u
#define URDOS_BENCH_LOAD_LC 2u

/*
 * The report, big-endian, URDOS_BENCH_REPORT_LEN octets (Le '3E'): X(name, offset, length). Millivolts are those of the
 * channel at the board's input (VSYS through its divider by three, C1 through the board's sense ratio); a channel with no
 * sample since the last report reads 0 0 0.
 */
#define URDOS_BENCH_REPORT(X)        \
    X(FORMAT, 0u, 1u)                \
    X(FLAGS, 1u, 1u)                 \
    X(VSYS_MIN, 2u, 2u)              \
    X(VSYS_MEAN, 4u, 2u)             \
    X(VSYS_MAX, 6u, 2u)              \
    X(C1_MIN, 8u, 2u)                \
    X(C1_MEAN, 10u, 2u)              \
    X(C1_MAX, 12u, 2u)               \
    X(SAMPLES, 14u, 4u)              \
    X(CHIP_RESET, 18u, 4u)           \
    X(BOD, 22u, 4u)                  \
    X(BROWNOUTS, 26u, 2u)            \
    X(UPTIME_MS, 28u, 4u)            \
    X(CLK_SYS_HZ, 32u, 4u)           \
    X(COMMANDS, 36u, 4u)             \
    X(LOAD_MS, 40u, 4u)              \
    X(LOAD_SIGNS_0, 44u, 4u)         \
    X(LOAD_SIGNS_1, 48u, 4u)         \
    X(LOAD_SIGN_FAILURES, 52u, 2u)   \
    X(LOAD_ERASES, 54u, 2u)          \
    X(LOAD_PROGRAMS, 56u, 2u)        \
    X(SCRATCH_SEQUENCE, 58u, 4u)     \
    X(RST_TO_ATR_US, 62u, 4u)

/* Format 02: format 01 and the time from RST to the last ATR's first character (register page UD-33). */
#define URDOS_BENCH_REPORT_LEN 66u
#define URDOS_BENCH_FORMAT 0x02u

/* The flags octet. */
#define URDOS_BENCH_FLAG_VBUS 0x01u           /* VBUS present (GPIO24 high): the board may run on USB power, the run is invalid */
#define URDOS_BENCH_FLAG_LOST 0x02u           /* samples were lost since the last report (the ring overran, or the order broke) */
#define URDOS_BENCH_FLAG_C1_CLIPPED 0x04u     /* a C1 sample at the ADC's top: C1 above what the sense input reads */
#define URDOS_BENCH_FLAG_COUNT_RESTARTED 0x08u /* the brown-out count's check word was broken at this start: counted from 0 */
#define URDOS_BENCH_FLAG_SIMULATED 0x10u      /* the values are a model's (urdos-host), not a board's */
#define URDOS_BENCH_FLAG_NO_SAMPLES 0x20u     /* no sample since the last report */
#define URDOS_BENCH_FLAG_LOAD_CUT 0x40u       /* the last load stopped early: a flash operation failed or left the area */
#define URDOS_BENCH_FLAG_ATR_FROM_ARM 0x80u   /* RST_TO_ATR_US counts from the contacts' arm: RST was high before it (UD-33) */

/* The ADC: 12 bits against its reference, the board's 3V3 (nominal, millivolts). */
#define URDOS_BENCH_ADC_TOP 4095u
#define URDOS_BENCH_ADC_REF_MV 3300u

/* What the port knows of the board, read for a report. */
typedef struct {
    bool vbus;
    bool simulated;
    bool count_restarted;
    uint32_t chip_reset;
    uint32_t bod;
    uint16_t brownouts;
    uint32_t uptime_ms;
    uint32_t clk_sys_hz;
    /* Microseconds from RST (or from the contacts' arm, atr_from_arm) to the last ATR's first character, as the
     * Pico 2's start measured it (ports/pico2/start.c, register page UD-33); 0: no ATR since power-on, or no contacts. */
    uint32_t rst_to_atr_us;
    bool atr_from_arm;
} urdos_bench_facts;

/* One channel's samples since the last report, in millivolts. */
typedef struct {
    uint16_t min;
    uint16_t max;
    uint64_t sum;
    uint32_t count;
} urdos_bench_channel;

typedef struct {
    urdos_bench_channel vsys;
    urdos_bench_channel c1;
    bool lost;
    bool c1_clipped;
} urdos_bench_stats;

/*
 * The scratch area of the flash the load erases and programs: offsets from the flash's start, whole sectors. The port's
 * memory map names it (ports/pico2/board.h PICO2_BENCH_SCRATCH_*); it is outside the store, the life-cycle unit and the
 * firmware, and every operation of the load is held to it here before the port is asked.
 */
typedef struct {
    uint32_t offset;
    uint32_t size;
    uint32_t sector;
    uint32_t page;
} urdos_bench_area;

/* The last load's counts, reported until the next load. */
typedef struct {
    uint32_t ms;
    uint32_t signs[2];
    uint16_t sign_failures;
    uint16_t erases;
    uint16_t programs;
    bool cut;
} urdos_bench_load;

typedef struct urdos_bench_port {
    void *ctx;
    const urdos_bench_area *area;
    /* Sampling armed at a command's start (true) and disarmed at its end (false); NULL: the port samples on its own. */
    void (*sampling)(void *ctx, bool on);
    /* The samples the port has taken and not yet counted, into urdos_bench_stats_add. */
    void (*drain)(void *ctx);
    /* Held (true): nothing is counted until it is let go (false); the report reads and clears the counts in between. */
    void (*hold)(void *ctx, bool held);
    void (*facts)(void *ctx, urdos_bench_facts *facts);
    uint64_t (*now_us)(void *ctx);
    /* The flash: read through the port, a sector erased and a page programmed, each at an offset from the flash's start. */
    bool (*read)(void *ctx, uint32_t offset, uint8_t *out, size_t len);
    bool (*erase)(void *ctx, uint32_t offset);
    bool (*program)(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
    /* The second core: signs until `until_us` (true: started); NULL or false: the load runs on one core. */
    bool (*second_start)(void *ctx, uint64_t until_us);
    /* Waits for the second core to stop and gives its signatures and failures. */
    void (*second_wait)(void *ctx, uint32_t *signs, uint16_t *failures);
} urdos_bench_port;

/* The stats a port's drain counts into: one per program, the bench's (urdos_bench_attach). */
typedef struct urdos_bench {
    const urdos_bench_port *port;
    urdos_bench_stats stats;
    uint32_t commands;
    urdos_bench_load last;
    /* The scratch area's next sector and its sequence: the count of sectors the load has erased in it, kept in the
     * sectors themselves (the first four octets of each), found again at the first load after a start. */
    bool placed;
    uint32_t next_sector;
    uint32_t sequence;
} urdos_bench;

/* A signer of the load: ECDSA P-256 under a fixed test key, its nonces from a generator of its own (never the card's). */
typedef struct {
    uint64_t state;
    uint32_t count;
} urdos_bench_signer;

void urdos_bench_init(urdos_bench *bench, const urdos_bench_port *port);

/* Channel values: an ADC reading in millivolts at the input, through a divider of num / den. */
uint16_t urdos_bench_mv(uint16_t raw, uint32_t num, uint32_t den);
void urdos_bench_stats_clear(urdos_bench_stats *stats);
/* One sample of each channel, raw ADC readings; `c1_num` / `c1_den` the board's C1 sense ratio. */
void urdos_bench_stats_add(urdos_bench_stats *stats, uint16_t vsys_raw, uint16_t c1_raw, uint32_t c1_num, uint32_t c1_den);

/* Whether a flash operation of `len` octets at `offset` lies inside the area: a sector (erase) or a page (program). */
bool urdos_bench_in_area(const urdos_bench_area *area, uint32_t offset, uint32_t len);

/* Every command of the card: counted, and sampled while it runs (core/src/card.c). NULL: no bench. */
void urdos_bench_command_begin(urdos_bench *bench);
void urdos_bench_command_end(urdos_bench *bench);

/* Whether this command (its first four octets at least) is the bench's: CLA, INS and P1. */
bool urdos_bench_claims(const urdos_bench *bench, const uint8_t *apdu, size_t len);
/* For a T=0 port: P3 of the bench's header is Le (the report and every refusal), or Lc (the load). */
bool urdos_bench_p3_is_le(const uint8_t header[5]);
/* The bench's answer: the response APDU's length in `out` (data and status). */
size_t urdos_bench_apdu(urdos_bench *bench, const uint8_t *apdu, size_t len, uint8_t *out, size_t cap);
/*
 * P2 '03' (UX-92): every test of the card's self-test runs and its report is the data, urdos_selftest_encode's octets, '90 00'
 * whatever the tests found; Le has to be the report's length ('6C XX' otherwise), and a command with data is '67 00'.
 */
struct urdos_card;
size_t urdos_bench_self_test(struct urdos_card *card, const uint8_t *apdu, size_t len, uint8_t *out, size_t cap);

/* The report into `out` (URDOS_BENCH_REPORT_LEN octets); the samples' counts are cleared. */
void urdos_bench_report(urdos_bench *bench, uint8_t out[URDOS_BENCH_REPORT_LEN]);
/* The load for `ms` milliseconds; its counts in bench->last. '90 00', or '6A 80' for a length outside 1 to 2000. */
urdos_sw urdos_bench_run_load(urdos_bench *bench, uint32_t ms);

/* One signature of the load; false when the library could not make it (its arena full, for one). */
void urdos_bench_signer_init(urdos_bench_signer *signer, uint32_t which);
bool urdos_bench_sign(urdos_bench_signer *signer);

#endif
