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
 * UrdOS tests: the Pico 2's start and its answer to a reset (ports/pico2/start.h), on a model of the
 * contacts with a clock of its own. The project had no model of the board's contacts before this file
 * (tests/test_iso_t0.c drives the core's T=0 by its characters, ports/host/link.c and tests/board_link.py
 * the USB link's power frames, none the pins): here RST, CLK and I/O are levels in time, the reader's
 * clock counts edges into 16 bits as the PWM slice does, an edge reaches the firmware only once it was
 * armed (the SDK clears a stale one), characters take 12 etu each, and the store's mount takes the time of
 * its page reads with the contacts served between them, as ports/pico2/main.c's flash_read serves them.
 *
 * Held: the order of the start (contacts, ATR, mount, card, self-test); an RST the reader raised before the firmware ran
 * (the release criterion's case: every activation on the terminal's supply is a cold start of the board) answered within
 * the 40000 clock cycles of TS 102 230-1 v17.3 clause 5.1.5.6.1.6 (and 5.1.4.4.2 b-2 for a warm reset); an RST edge during the mount answered the same way;
 * a PPS right after the ATR answered within 9600 etu (TS 102 230-1 v17.3 clause 6.5.4.2 step 4) while the mount runs; a
 * header held with NULL procedure bytes owed (TS 102 221 v18.4 clause 7.2.2.3.1); RST falling during the start; the I/O
 * line low (class C) and no clock; the loopback self-test only with USB's VBUS; the clock's count of 16 bits over a fresh
 * window (pico2_clock_hz); and the ATR sent against the card's own.
 */
#include <stdio.h>
#include <string.h>

#include "../ports/pico2/board.h"
#include "../ports/pico2/start.h"
#include "check.h"
#include "support.h"
#include "urdos/atr.h"
#include "urdos/card.h"
#include "urdos/iso_t0.h"

#define NEVER UINT64_MAX
#define QUEUE_MAX 320u /* A block longer than the link keeps */
#define SENT_MAX 64u
#define LOG_MAX 16u

typedef struct {
    uint8_t octet;
    uint64_t after_us; /* the character's leading edge, counted from the end of the card's last character out */
    bool parity_error; /* Taken by T = 1's receiver with a wrong parity (start.h PICO2_PARITY_ERROR) */
} scripted;

typedef struct {
    /* the contacts */
    uint64_t now;
    uint32_t hz;             /* the reader's clock; 0: none */
    uint64_t clock_from;     /* when it started */
    uint64_t rst_rise;       /* RST high from here (NEVER: never) */
    uint64_t rst_fall;       /* RST low again from here */
    uint64_t rst_rise2;      /* a second rise (a warm reset or a new activation) */
    bool io_low;             /* the I/O line low (class C: the reader's level under the pins' VIH) */
    bool armed;              /* RST's edge enabled */
    uint64_t armed_at;
    bool edge_seen;          /* the first rise delivered as an edge */
    bool edge2_seen;
    pico2_link *link;
    /* what went out */
    uint8_t sent[SENT_MAX];
    uint64_t sent_at[SENT_MAX]; /* each character's leading edge */
    size_t sent_len;
    uint64_t line_free;      /* the end of the card's last character out */
    uint32_t etu_clocks;
    unsigned sends;
    /* what comes in: a queue the terminal sends after the card's last character */
    scripted queue[QUEUE_MAX];
    size_t queued;
    size_t taken;
    uint64_t taken_at[QUEUE_MAX]; /* Each character's leading edge as taken */
    uint64_t base;           /* the time the queue counts from */
    uint64_t last_in;        /* the leading edge of the last character taken */
    /* NULL procedure bytes owed */
    bool holding;
    uint64_t hold_from;
    unsigned holds;
    /* the steps of the start */
    const char *log[LOG_MAX];
    size_t logged;
    unsigned pages;          /* the mount's page reads */
    uint64_t page_us;
    uint64_t mount_from;
    uint64_t mount_to;
    uint64_t rise_at_page;   /* NEVER, or the page of the mount at which RST rises (an edge during the mount) */
    uint64_t pulse_us;       /* 0, or how long that RST stays high: a pulse that is over before the next poll */
    bool vbus;
    bool selftest_ran;
    bool card_set;
    unsigned events;
    char last_event[40];
} model;

static model m;
static pico2_link link_under_test;
static urdos_t0 t0_under_test;
static urdos_features offer;

static bool level_at(uint64_t t)
{
    return (t >= m.rst_rise && t < m.rst_fall) || t >= m.rst_rise2;
}

/* Time goes on; an edge reaches the firmware only while it is armed (gpio_set_irq_enabled clears a stale one). */
static void advance(uint64_t us)
{
    m.now += us;
    if (m.armed && m.link != NULL) {
        if (!m.edge_seen && m.rst_rise != NEVER && m.now >= m.rst_rise && m.rst_rise >= m.armed_at) {
            m.edge_seen = true;
            pico2_link_rose(m.link, (uint32_t)m.rst_rise);
        }
        if (!m.edge2_seen && m.rst_rise2 != NEVER && m.now >= m.rst_rise2) {
            m.edge2_seen = true;
            pico2_link_rose(m.link, (uint32_t)m.rst_rise2);
        }
    }
}

static bool hal_rst(void *ctx)
{
    (void)ctx;
    return level_at(m.now);
}

static bool hal_io(void *ctx)
{
    (void)ctx;
    advance(1u);
    return !m.io_low;
}

static uint64_t hal_now(void *ctx)
{
    (void)ctx;
    advance(1u);
    return m.now;
}

static uint16_t hal_clock(void *ctx)
{
    (void)ctx;
    if (m.hz == 0u || m.now < m.clock_from) {
        return 0x1234u;
    }
    /* A count that starts high, so that a window across its wrap is the common case here. */
    return (uint16_t)(0xFF00u + (m.now - m.clock_from) * m.hz / 1000000u);
}

static uint64_t etu_ns(void)
{
    return (uint64_t)m.etu_clocks * 1000000000u / m.hz;
}

static void hal_speed(void *ctx, uint32_t etu_clocks, uint32_t hz)
{
    (void)ctx;
    (void)hz;
    m.etu_clocks = etu_clocks;
}

static bool hal_send(void *ctx, const uint8_t *octets, size_t n, bool after_terminal)
{
    size_t i;

    (void)ctx;
    m.sends++;
    if (after_terminal) {
        advance(3u * etu_ns() / 1000u + 1u);
    }
    for (i = 0u; i < n; i++) {
        if (!level_at(m.now)) {
            return false;
        }
        if (m.sent_len < SENT_MAX) {
            m.sent_at[m.sent_len] = m.now;
            m.sent[m.sent_len++] = octets[i];
        }
        advance(12u * etu_ns() / 1000u + 1u);
    }
    m.line_free = m.now;
    m.base = m.now;
    return true;
}

static int hal_receive(void *ctx)
{
    (void)ctx;
    if (m.holding || m.taken >= m.queued) {
        return -1;
    }
    if (m.now < m.base + m.queue[m.taken].after_us) {
        return -1;
    }
    m.last_in = m.base + m.queue[m.taken].after_us;
    m.taken_at[m.taken] = m.last_in;
    /* The next character counts from this one's leading edge (12 etu each at least). */
    m.base = m.last_in;
    if (m.queue[m.taken].parity_error) {
        return PICO2_PARITY_ERROR | (int)m.queue[m.taken++].octet;
    }
    return m.queue[m.taken++].octet;
}

static void hal_hold(void *ctx, bool on)
{
    (void)ctx;
    if (on && !m.holding) {
        m.hold_from = m.now;
        m.holds++;
    }
    m.holding = on;
}

static void hal_event(void *ctx, const char *what)
{
    (void)ctx;
    m.events++;
    (void)snprintf(m.last_event, sizeof(m.last_event), "%s", what);
}

static const pico2_contacts contacts = { NULL, hal_rst, hal_io, hal_now, hal_clock, hal_speed, hal_send, hal_receive, hal_hold, hal_event };

static void note_step(const char *step)
{
    if (m.logged < LOG_MAX) {
        m.log[m.logged++] = step;
    }
}

static void op_arm(void *ctx)
{
    (void)ctx;
    note_step("arm");
    m.armed = true;
    m.armed_at = m.now;
    m.link = &link_under_test;
    pico2_link_armed(&link_under_test);
}

static void op_poll(void *ctx)
{
    (void)ctx;
    note_step("poll");
    pico2_link_poll(&link_under_test);
}

/* The store's mount: its page reads, each served the contacts first (ports/pico2/main.c flash_read). */
static bool op_mount(void *ctx)
{
    unsigned page;

    (void)ctx;
    note_step("mount");
    m.mount_from = m.now;
    for (page = 0u; page < m.pages; page++) {
        if (page == m.rise_at_page) {
            m.rst_rise = m.now;
            m.clock_from = m.now - 100u;
            if (m.pulse_us != 0u) {
                m.rst_fall = m.now + m.pulse_us;
            }
        }
        pico2_link_poll(&link_under_test);
        advance(m.page_us);
    }
    m.mount_to = m.now;
    return true;
}

static void op_card(void *ctx)
{
    (void)ctx;
    note_step("card");
    m.card_set = true;
}

static bool op_vbus(void *ctx)
{
    (void)ctx;
    return m.vbus;
}

static bool op_rst(void *ctx)
{
    (void)ctx;
    return level_at(m.now);
}

static bool op_clock(void *ctx)
{
    (void)ctx;
    /* The reader's clock runs from clock_from, RST low or high: it raises RST 400 cycles or more after it. */
    return m.hz != 0u && m.clock_from != NEVER && m.now >= m.clock_from;
}

static void op_selftest(void *ctx)
{
    (void)ctx;
    note_step("selftest");
    m.selftest_ran = true;
}

static uint64_t op_now(void *ctx)
{
    (void)ctx;
    advance(1u);
    return m.now;
}

static bool op_atr_sent(void *ctx)
{
    (void)ctx;
    return link_under_test.atrs != 0u;
}

static const pico2_start_ops ops = { NULL, op_arm, op_poll, op_mount, op_card, op_vbus, op_rst, op_clock, op_selftest, op_now, op_atr_sent };

/* A board that starts `boot_us` after the reader's VCC: the reader's clock from `clock_at`, RST from `rise_at`. */
static void model_reset(uint64_t boot_us, uint32_t hz, uint64_t clock_at, uint64_t rise_at)
{
    memset(&m, 0, sizeof(m));
    m.now = boot_us;
    m.hz = hz;
    m.clock_from = clock_at;
    m.rst_rise = rise_at;
    m.rst_fall = NEVER;
    m.rst_rise2 = NEVER;
    m.etu_clocks = 372u;
    m.pages = 2000u;
    m.page_us = 60u;
    m.rise_at_page = NEVER;
    m.mount_from = 0u;
    offer = pico2_features(&urdos_build_features);
    pico2_link_init(&link_under_test, &contacts, &offer, &t0_under_test);
}

static void queue(const uint8_t *octets, size_t n, uint64_t first_after_us, uint64_t gap_us)
{
    size_t i;

    for (i = 0u; i < n && m.queued < QUEUE_MAX; i++) {
        m.queue[m.queued].octet = octets[i];
        m.queue[m.queued].after_us = (i == 0u) ? first_after_us : gap_us;
        m.queued++;
    }
}

static uint64_t cycles(uint64_t from_us, uint64_t to_us)
{
    return (to_us - from_us) * m.hz / 1000000u;
}

static bool order_is(const char *const *want, size_t n)
{
    size_t i;

    if (m.logged != n) {
        return false;
    }
    for (i = 0u; i < n; i++) {
        if (strcmp(m.log[i], want[i]) != 0) {
            return false;
        }
    }
    return true;
}

static void test_clock_window(void)
{
    /* 4976 edges across the wrap of 16 bits, in 1 ms: 4.976 MHz. */
    CHECK_EQ_U(pico2_clock_hz(0xFFF0u, 0x1360u, 1000u), 4976000u);
    CHECK_EQ_U(pico2_clock_hz(0x0000u, 0x0FA0u, 1000u), 4000000u);
    /* The longest window it counts in, and none longer: 65 536 edges would read as none. */
    CHECK_EQ_U(pico2_clock_hz(0u, 65000u, PICO2_CLOCK_WINDOW_MAX_US), 10000000u);
    CHECK_EQ_U(pico2_clock_hz(0u, 100u, PICO2_CLOCK_WINDOW_MAX_US + 1u), 0u);
    CHECK_EQ_U(pico2_clock_hz(0u, 100u, 13108u), 0u);
    CHECK_EQ_U(pico2_clock_hz(5u, 9u, 0u), 0u);
    /* The window itself: at the fastest clock taken, 1 ms is far inside what 16 bits count. */
    CHECK((uint64_t)PICO2_CLK_MAX_HZ * PICO2_CLOCK_WINDOW_MAX_US / 1000000u <= 65535u);
    CHECK(PICO2_CLOCK_WINDOW_US <= PICO2_CLOCK_WINDOW_MAX_US);
}

static void test_selftest_gate(void)
{
    CHECK(pico2_selftest_allowed(true, false, false));
    CHECK(!pico2_selftest_allowed(false, false, false));
    CHECK(!pico2_selftest_allowed(true, true, false));
    CHECK(!pico2_selftest_allowed(true, false, true));
    CHECK(!pico2_selftest_allowed(false, true, true));
}

/*
 * The release criterion's case: on the terminal's supply the reader's RST rose before the firmware ran. The board starts
 * 5 ms after VCC (the crystal's 1 ms, the boot ROM, the SDK's start: expected, the bench's P7 measures it), the reader
 * raised RST 400 clock cycles after its clock.
 */
static void test_rst_high_at_start(void)
{
    static const char *const want[] = { "arm", "poll", "mount", "poll", "card", "poll" };
    uint8_t atr[URDOS_ATR_MAX];
    size_t atr_len;
    uint64_t rise = 200u + 400u * 1000000u / 4800000u;

    model_reset(5000u, 4800000u, 200u, rise);
    m.vbus = false;
    CHECK(pico2_start(&ops));
    CHECK(order_is(want, sizeof(want) / sizeof(want[0])));
    atr_len = urdos_atr_build(&offer, atr, sizeof(atr));
    CHECK(m.sent_len == atr_len && memcmp(m.sent, atr, atr_len) == 0);
    /* The ATR's first character before the mount began, within 40000 clock cycles of the rise and at least 400 after it. */
    CHECK(m.sent_len > 0u && m.sent_at[0] < m.mount_from);
    CHECK(m.sent_len > 0u && cycles(rise, m.sent_at[0]) < 40000u && cycles(rise, m.sent_at[0]) >= 400u);
    CHECK(link_under_test.answered && !link_under_test.due);
    CHECK_EQ_U(link_under_test.hz / 100000u, 48u);
    /* On the terminal's supply (no VBUS) the loopback never drives the terminal's I/O. */
    CHECK(!m.selftest_ran);
    /* The ATR is the board's: class B alone (TA after T = 15 '02'). */
    CHECK(atr_len > 5u && atr[4] == 0x3Fu && atr[5] == 0x02u);
}

/* An RST that rises while the store is mounted (a board on USB whose reader activates it then). */
static void test_rst_edge_during_mount(void)
{
    static const char *const want[] = { "arm", "poll", "mount", "poll", "card", "poll" };
    uint64_t rise;

    model_reset(5000u, 3570000u, NEVER, NEVER);
    m.rise_at_page = 700u;
    m.vbus = true;
    CHECK(pico2_start(&ops));
    CHECK(order_is(want, sizeof(want) / sizeof(want[0])));
    rise = m.rst_rise;
    CHECK(rise > m.mount_from && rise < m.mount_to);
    CHECK(m.sent_len > 0u && m.sent_at[0] > rise && m.sent_at[0] < m.mount_to);
    CHECK(m.sent_len > 0u && cycles(rise, m.sent_at[0]) < 40000u && cycles(rise, m.sent_at[0]) >= 400u);
    CHECK(link_under_test.answered);
    /* VBUS present, but the reader is on: no loopback. */
    CHECK(!m.selftest_ran);
    /* No reader at all and VBUS present: the loopback runs, after the card. */
    model_reset(5000u, 0u, NEVER, NEVER);
    m.vbus = true;
    CHECK(pico2_start(&ops));
    CHECK(m.selftest_ran && m.logged == 7u && strcmp(m.log[6], "selftest") == 0 && m.sent_len == 0u);
}

/* A PPS right after the ATR, while the mount runs: answered from the ATR's offer within 9600 etu, no card needed. */
static void test_pps_after_atr(void)
{
    static const uint8_t pps[] = { 0xFF, 0x10, 0x95, 0x7A };
    static const uint8_t pps0_alone[] = { 0xFF, 0x00, 0xFF };
    uint64_t etu_us;
    size_t atr_len;

    model_reset(5000u, 4800000u, 200u, 300u);
    /* An offer of (372, 1) alone (TA1 '11', the board's default): no PPS1 taken. */
    offer.ta1 = 0x11u;
    etu_us = 372u * 1000000u / 4800000u + 1u;
    /* 16 etu after the ATR's last character, then 12 etu apart. */
    queue(pps, sizeof(pps), 16u * etu_us, 12u * etu_us);
    CHECK(pico2_start(&ops));
    atr_len = link_under_test.atr_len;
    CHECK(m.taken == sizeof(pps));
    CHECK(m.sent_len == atr_len + sizeof(pps0_alone) && memcmp(&m.sent[atr_len], pps0_alone, sizeof(pps0_alone)) == 0);
    /* Its first character within 9600 etu of the PPS's last (here far sooner: one page read), and before the card. */
    CHECK(m.sent_len > atr_len && m.sent_at[atr_len] > m.last_in && cycles(m.last_in, m.sent_at[atr_len]) < 9600u * 372u);
    CHECK(m.sent_len > atr_len && m.sent_at[atr_len] < m.mount_to);
    CHECK(urdos_t0_etu_clocks(&t0_under_test) == 372u && m.etu_clocks == 372u);
    CHECK(!t0_under_test.negotiable && !m.holding);
    /* An offer of '95' (the workstation's TA1): the same PPS taken, and the speed changed after the answer. */
    model_reset(5000u, 4800000u, 200u, 300u);
    offer.ta1 = 0x95u;
    queue(pps, sizeof(pps), 16u * etu_us, 12u * etu_us);
    CHECK(pico2_start(&ops));
    atr_len = link_under_test.atr_len;
    CHECK(m.sent_len == atr_len + sizeof(pps) && memcmp(&m.sent[atr_len], pps, sizeof(pps)) == 0);
    CHECK(m.etu_clocks == 32u);
}

/*
 * The offer of the build switch PICO2_T1_OFFER (board.h), TA1 '95' and T = 1 beside T = 0, set here
 * whichever offer the build takes: its ATR offers both; a PPS to T = 0 with '94', '95' or '96' and a PPS to
 * T = 1 with '96' are answered from it within 9600 etu while the mount runs, each at its new speed after;
 * after the PPS to T = 1 the characters of the first block are kept for the session (the T = 0 header
 * buffer), a wrong parity marked, nothing answered and no NULL byte owed (T = 1 has none, clause 7.2.3.1.4).
 */
static void test_pps_t1_during_start(void)
{
    static const uint8_t pps_t1[] = { 0xFF, 0x11, PICO2_OPTION_TA1, (uint8_t)(0xFFu ^ 0x11u ^ PICO2_OPTION_TA1) };
    static const uint8_t block[] = { 0x00, 0x00, 0x05, 0x00, 0xB0, 0x00, 0x00, 0x0A, 0xBF };
    static const uint8_t pps_t0[3][4] = { { 0xFF, 0x10, 0x94, 0x7B }, { 0xFF, 0x10, 0x95, 0x7A }, { 0xFF, 0x10, 0x96, 0x79 } };
    static const uint32_t etu_of[3] = { 64u, 32u, 16u };
    uint8_t atr[URDOS_ATR_MAX];
    size_t atr_len;
    uint64_t etu_us = 372u * 1000000u / 4800000u + 1u;
    size_t i;

    model_reset(5000u, 4800000u, 200u, 300u);
    link_under_test.interfaces = PICO2_OPTION_INTERFACES;
    offer.ta1 = PICO2_OPTION_TA1;
    queue(pps_t1, sizeof(pps_t1), 16u * etu_us, 12u * etu_us);
    /* The block 22 etu and more after the PPS answer, its characters 11 etu apart (at the new speed: 16 clocks an etu). */
    queue(block, sizeof(block), 30u * etu_us, 1u);
    m.queue[sizeof(pps_t1) + 4u].parity_error = true;
    CHECK(pico2_start(&ops));
    atr_len = link_under_test.atr_len;
    CHECK(atr_len == urdos_atr_build_offer(&offer, URDOS_ATR_T1, atr, sizeof(atr)) && memcmp(m.sent, atr, atr_len) == 0);
    CHECK(m.taken == sizeof(pps_t1) + sizeof(block));
    CHECK(m.sent_len == atr_len + sizeof(pps_t1) && memcmp(&m.sent[atr_len], pps_t1, sizeof(pps_t1)) == 0);
    CHECK(m.sent_len > atr_len && m.sent_at[atr_len] > m.taken_at[3] && cycles(m.taken_at[3], m.sent_at[atr_len]) < 9600u * 372u);
    CHECK(m.etu_clocks == 512u >> ((PICO2_OPTION_TA1 & 0x0Fu) - 1u) && t0_under_test.protocol == 1u && !m.holding && m.holds == 0u);
    CHECK(link_under_test.t1_pending_len == sizeof(block) && memcmp(t0_under_test.apdu, block, sizeof(block)) == 0);
    CHECK_EQ_U(link_under_test.t1_pending_parity, 5u);
    /* The start's ATR says T = 1 and LSIs where asked, never a terminated card (no card is known before the store). */
    {
        uint8_t a1[URDOS_ATR_MAX];
        uint8_t a2[URDOS_ATR_MAX];
        static urdos_t0 t0;
        size_t n1 = urdos_t0_atr_offer_with(&t0, &offer, URDOS_ATR_T1 | URDOS_ATR_TERMINATED, true, a1, sizeof(a1));
        size_t n2 = urdos_atr_build_offer(&offer, URDOS_ATR_T1, a2, sizeof(a2));

        CHECK(n1 == n2 && memcmp(a1, a2, n1) == 0 && t0.offer_interfaces == URDOS_ATR_T1);
    }
    /* An activation's end lets go of what was kept. */
    pico2_link_end(&link_under_test);
    CHECK(link_under_test.t1_pending_len == 0u && link_under_test.t1_pending_parity == 0u);
    /*
     * More characters than a block holds: one block's worth kept, the rest dropped, never written past t0.apdu; of two
     * parity errors the first is the one recorded.
     */
    {
        static uint8_t many[PICO2_T1_PENDING_MAX + 20u];

        memset(many, 0x5A, sizeof(many));
        model_reset(5000u, 4800000u, 200u, 300u);
        link_under_test.interfaces = PICO2_OPTION_INTERFACES;
        offer.ta1 = PICO2_OPTION_TA1;
        queue(pps_t1, sizeof(pps_t1), 16u * etu_us, 12u * etu_us);
        queue(many, sizeof(many), 30u * etu_us, 1u);
        m.queue[sizeof(pps_t1) + 2u].parity_error = true;
        m.queue[sizeof(pps_t1) + 6u].parity_error = true;
        CHECK(pico2_start(&ops));
        CHECK(m.taken == sizeof(pps_t1) + sizeof(many) && t0_under_test.protocol == 1u);
        CHECK_EQ_U(link_under_test.t1_pending_len, PICO2_T1_PENDING_MAX);
        CHECK_EQ_U(link_under_test.t1_pending_parity, 3u);
        CHECK(m.sent_len == link_under_test.atr_len + sizeof(pps_t1));
    }
    /* The same offer without T = 1 in its ATR (interfaces 0): no answer to a PPS to T = 1, the protocol stays T = 0. */
    model_reset(5000u, 4800000u, 200u, 300u);
    link_under_test.interfaces = 0u;
    offer.ta1 = PICO2_OPTION_TA1;
    queue(pps_t1, sizeof(pps_t1), 16u * etu_us, 12u * etu_us);
    CHECK(pico2_start(&ops));
    CHECK(m.sent_len == link_under_test.atr_len && t0_under_test.protocol == 0u);
    /* T = 0 at each faster pair an offer of '96' has, and at those of the board's own TA1 ('96' beyond '95' answered without PPS1). */
    for (i = 0u; i < 6u; i++) {
        bool fast = i < 3u;
        bool taken = fast || (pps_t0[i % 3u][2] & 0x0Fu) <= (PICO2_OPTION_TA1 & 0x0Fu);

        model_reset(5000u, 4800000u, 200u, 300u);
        link_under_test.interfaces = PICO2_OPTION_INTERFACES;
        offer.ta1 = fast ? 0x96u : PICO2_OPTION_TA1;
        queue(pps_t0[i % 3u], 4u, 16u * etu_us, 12u * etu_us);
        CHECK(pico2_start(&ops));
        atr_len = link_under_test.atr_len;
        if (taken) {
            CHECK(m.sent_len == atr_len + 4u && memcmp(&m.sent[atr_len], pps_t0[i % 3u], 4u) == 0);
            CHECK(m.etu_clocks == etu_of[i % 3u] && t0_under_test.protocol == 0u);
        } else {
            CHECK(m.sent_len == atr_len + 3u && m.sent[atr_len + 1u] == 0x00u && m.etu_clocks == 372u);
        }
    }
}

/* A header right after the ATR, while the mount runs: held, NULL procedure bytes owed from its fifth character. */
static void test_header_held(void)
{
    static const uint8_t select_mf[] = { 0x00, 0xA4, 0x00, 0x04, 0x02 };
    uint64_t etu_us = 372u * 1000000u / 4800000u + 1u;
    size_t atr_len;

    model_reset(5000u, 4800000u, 200u, 300u);
    queue(select_mf, sizeof(select_mf), 16u * etu_us, 12u * etu_us);
    CHECK(pico2_start(&ops));
    atr_len = link_under_test.atr_len;
    /* Nothing sent after the ATR: no procedure byte, no command run (there is no card in the link). */
    CHECK(m.sent_len == atr_len);
    CHECK(m.taken == sizeof(select_mf) && urdos_t0_held(&t0_under_test) && t0_under_test.card == NULL);
    /* The hold from the header's last character on, within a page read of it, and still on when the start is over. */
    CHECK(m.holding && m.holds == 1u && link_under_test.holding);
    CHECK(m.hold_from >= m.last_in && m.hold_from - m.last_in <= m.page_us + 2u * 12u * etu_us);
    /* The work waiting time at this clock, 960 x 10 x 372 cycles: the hold starts long before it runs out. */
    CHECK(cycles(m.last_in, m.hold_from) < 960u * 10u * 372u);
    /* RST falls: the activation is over, the hold let go. */
    m.rst_fall = m.now + 10u;
    advance(20u);
    pico2_link_poll(&link_under_test);
    CHECK(!m.holding && !link_under_test.answered && !link_under_test.holding);
}

/* RST falls during the start after the ATR, and rises again: a second ATR, cold (no card has started). */
static void test_rst_falls_during_start(void)
{
    model_reset(5000u, 4800000u, 200u, 300u);
    m.rst_fall = 5000u + 50000u;
    m.rst_rise2 = 5000u + 80000u;
    CHECK(pico2_start(&ops));
    CHECK(m.sends == 2u && m.sent_len == 2u * link_under_test.atr_len);
    CHECK(link_under_test.answered && t0_under_test.cold);
    CHECK(m.sent_len > link_under_test.atr_len && m.sent_at[link_under_test.atr_len] > m.rst_rise2 &&
          cycles(m.rst_rise2, m.sent_at[link_under_test.atr_len]) < 40000u);
}

/* The I/O line low (class C: the reader's 1.8 V under the pins' VIH) and RST without a clock: no ATR, nothing retried. */
static void test_mute_and_no_clock(void)
{
    model_reset(5000u, 4800000u, 200u, 300u);
    m.io_low = true;
    CHECK(pico2_start(&ops));
    CHECK(m.sent_len == 0u && !link_under_test.answered && !link_under_test.due);
    CHECK(strncmp(m.last_event, "I/O low", 7u) == 0);
    CHECK_EQ_U(pico2_link_answer(&link_under_test, true), PICO2_ATR_MUTE);
    model_reset(5000u, 0u, NEVER, 300u);
    CHECK(pico2_start(&ops));
    CHECK(m.sent_len == 0u && !link_under_test.answered && !link_under_test.due);
    CHECK(strncmp(m.last_event, "RST, no CLK", 11u) == 0);
    CHECK_EQ_U(pico2_link_answer(&link_under_test, true), PICO2_ATR_NO_CLOCK);
    /* An RST pulse during the mount, over before the next poll: its edge is no reset to answer, nothing is tried. */
    model_reset(5000u, 4800000u, 200u, NEVER);
    m.rise_at_page = 30u;
    m.pulse_us = 10u;
    CHECK(pico2_start(&ops));
    CHECK(m.edge_seen && m.sends == 0u && m.sent_len == 0u && !link_under_test.answered);
    /* RST low and no edge: nothing due, nothing sent. */
    model_reset(5000u, 4800000u, 200u, NEVER);
    CHECK(pico2_start(&ops));
    CHECK(m.sent_len == 0u && !pico2_link_due(&link_under_test));
}

/* The ATR the board sends against the card's own: the same for a card on its platform, not for one without. */
static void test_atr_against_card(void)
{
    urdos_features board = pico2_features(&urdos_build_features);
    const urdos_features *held;

    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    CHECK(card.platform != NULL);
    held = card.features;
    card.features = &board;
    CHECK(pico2_atr_matches(&card, &board, 0u));
    /* A card that offers T = 1 (main.c card_setup) against the board's ATR with T = 1, and without it. */
    card.interfaces = PICO2_OPTION_INTERFACES;
    CHECK(pico2_atr_matches(&card, &board, PICO2_OPTION_INTERFACES));
    /* What the start sent never says terminated, whatever it is given. */
    CHECK(pico2_atr_matches(&card, &board, PICO2_OPTION_INTERFACES | URDOS_ATR_TERMINATED));
    CHECK(!pico2_atr_matches(&card, &board, 0u));
    card.interfaces = 0u;
    CHECK(!pico2_atr_matches(&card, &board, PICO2_OPTION_INTERFACES));
    /* The same length and another octet: a card whose TA1 offers (512, 8) alone against the board's '95' is not the same ATR. */
    {
        urdos_features faster = board;
        uint8_t a1[URDOS_ATR_MAX];
        uint8_t a2[URDOS_ATR_MAX];

        faster.ta1 = 0x94u;
        card.features = &faster;
        /* The premise: the two ATRs are of one length, so only their octets can tell them apart. */
        CHECK(urdos_card_atr(&card, a1, sizeof(a1)) == urdos_atr_build(&board, a2, sizeof(a2)) && memcmp(a1, a2, 2u) == 0);
        CHECK(!pico2_atr_matches(&card, &board, 0u));
    }
    card.features = held;
    fresh();
    held = card.features;
    card.features = &board;
    CHECK(card.platform == NULL && !pico2_atr_matches(&card, &board, 0u));
    /* Once the card is known the link answers with the card's own ATR (here without TB3's eUICC functions), not the offer's. */
    {
        uint8_t own[URDOS_ATR_MAX];
        size_t own_len = urdos_card_atr(&card, own, sizeof(own));

        model_reset(5000u, 4800000u, 200u, 300u);
        m.armed = true;
        CHECK_EQ_U(pico2_link_answer_card(&link_under_test, &card, false), PICO2_ATR_SENT);
        CHECK(m.sent_len == own_len && memcmp(m.sent, own, own_len) == 0);
        CHECK(t0_under_test.card == &card && t0_under_test.offer == NULL && !t0_under_test.cold);
        CHECK_EQ_U(pico2_link_answer(&link_under_test, true), PICO2_ATR_SENT);
        CHECK(m.sent_len > own_len && t0_under_test.offer == &offer);
    }
    card.features = held;
    fresh();
}

/*
 * Whether the card's start writes the flash (on the terminal's supply a deactivation during a write is a power
 * cut of the board): a card on a platform on the flash model with the Pico 2's erase unit, powered on twice.
 */
static void test_start_writes(void)
{
    unsigned long programs;
    unsigned long erases;

    fresh_on(TEST_ON_SLICE_SECTOR, 0u);
    CHECK(card.platform != NULL);
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    urdos_card_power_off(&card);
    programs = card_flash.programs;
    erases = card_flash.erases;
    urdos_card_power_on(&card);
    printf("  pico2 start: a card's power-on on a platform wrote %lu pages and erased %lu sectors\n", card_flash.programs - programs,
           card_flash.erases - erases);
    CHECK_EQ_U(card_flash.programs - programs, 0u);
    CHECK_EQ_U(card_flash.erases - erases, 0u);
    fresh();
}

/*
 * The wait for the first ATR before the mount (pico2_first_atr_awaited, PICO2_FIRST_ATR_WAIT_US). On the
 * terminal's supply the reader raises RST some time after the board runs; the mount, which may erase with the interrupts
 * off, waits for that ATR, and for no reader on USB.
 */
static void test_first_atr_wait(void)
{
    static const char *const want_usb[] = { "arm", "poll", "mount", "poll", "card", "poll", "selftest" };
    uint64_t rise;

    CHECK(pico2_first_atr_awaited(false, false, false));
    CHECK(pico2_first_atr_awaited(true, true, false));
    CHECK(pico2_first_atr_awaited(true, false, true));
    CHECK(pico2_first_atr_awaited(false, true, true));
    CHECK(!pico2_first_atr_awaited(true, false, false));
    /* No VBUS: the reader's clock from 20 ms, RST 400 cycles later at 1 MHz; its ATR before the mount, within the window. */
    rise = 20000u + 400u;
    model_reset(5000u, 1000000u, 20000u, rise);
    CHECK(pico2_start(&ops));
    CHECK(m.edge_seen && link_under_test.atrs == 1u);
    CHECK(m.sent_len > 0u && m.sent_at[0] < m.mount_from);
    CHECK(m.sent_len > 0u && cycles(rise, m.sent_at[0]) >= 400u && cycles(rise, m.sent_at[0]) < 40000u);
    /* ... and the mount right after its last character (15 of 12 etu at 1 MHz, some 67 ms), not at the end of the wait. */
    CHECK(m.mount_from >= m.line_free && m.mount_from - m.line_free < 1000u);
    /* The same at 5 MHz with RST 150 ms after the board runs. */
    rise = 5000u + 150000u;
    model_reset(5000u, 5000000u, rise - 100u, rise);
    CHECK(pico2_start(&ops));
    CHECK(m.sent_len > 0u && m.sent_at[0] < m.mount_from && cycles(rise, m.sent_at[0]) < 40000u);
    /* No VBUS and no reader within the wait: the mount after 200 ms, and no ATR. */
    model_reset(5000u, 0u, NEVER, NEVER);
    CHECK(pico2_start(&ops));
    CHECK(m.sent_len == 0u && link_under_test.atrs == 0u);
    CHECK(m.mount_from >= 5000u + PICO2_FIRST_ATR_WAIT_US && m.mount_from < 5000u + PICO2_FIRST_ATR_WAIT_US + 1000u);
    /* An RST that rises after the wait: answered during the mount, as before. */
    rise = 5000u + PICO2_FIRST_ATR_WAIT_US + 10000u;
    model_reset(5000u, 4800000u, rise - 100u, rise);
    CHECK(pico2_start(&ops));
    CHECK(m.mount_from < rise && m.sent_len > 0u && m.sent_at[0] > rise && cycles(rise, m.sent_at[0]) < 40000u);
    /* VBUS with no RST and no clock: no wait, the mount at once (a board on USB without a reader). */
    model_reset(5000u, 0u, NEVER, NEVER);
    m.vbus = true;
    CHECK(pico2_start(&ops));
    CHECK(order_is(want_usb, sizeof(want_usb) / sizeof(want_usb[0])));
    CHECK(m.mount_from - 5000u < 1000u);
    /* VBUS and the reader's clock already running, RST 30 ms later: waited for. */
    rise = 5000u + 30000u;
    model_reset(5000u, 4000000u, 1000u, rise);
    m.vbus = true;
    CHECK(pico2_start(&ops));
    CHECK(m.sent_len > 0u && m.sent_at[0] < m.mount_from && cycles(rise, m.sent_at[0]) < 40000u);
    /* An ATR stays counted when RST falls after it (here 30 ms after the board runs, the ATR whole by then): no more wait. */
    model_reset(5000u, 4800000u, 200u, 300u);
    m.rst_fall = 5000u + 30000u;
    CHECK(pico2_start(&ops));
    CHECK(link_under_test.atrs == 1u && m.mount_from < 5000u + 40000u);
    /* An ATR cut short (RST falls during it) is not one: the wait goes on for the next rise. */
    model_reset(5000u, 4800000u, 200u, 300u);
    m.rst_fall = 5000u + 3000u;
    m.rst_rise2 = 5000u + 60000u;
    CHECK(pico2_start(&ops));
    CHECK(link_under_test.atrs == 1u && m.sent_len > 0u && m.sent_at[m.sent_len - 1u] < m.mount_from);
    CHECK(m.mount_from > m.rst_rise2);
}

/* The time from RST to the ATR's first character, as the link keeps it and the display shows it (UD-33). */
static void test_rst_to_atr_time(void)
{
    uint64_t rise;

    /* RST's edge during the wait: counted from the edge, to the first character within a few microseconds. */
    rise = 5000u + 20000u;
    model_reset(5000u, 4800000u, rise - 100u, rise);
    CHECK(pico2_start(&ops));
    CHECK(!link_under_test.by_level && m.sent_len > 0u);
    CHECK(m.sent_len > 0u && link_under_test.atr_after_us <= m.sent_at[0] - rise && m.sent_at[0] - rise - link_under_test.atr_after_us < 5u);
    /* The fresh clock window and the looks at I/O: about 1.1 ms. */
    CHECK(link_under_test.atr_after_us >= PICO2_CLOCK_WINDOW_US && link_under_test.atr_after_us < PICO2_CLOCK_WINDOW_US + 300u);
    CHECK(strncmp(m.last_event, "RST>ATR ", 8u) == 0);
    /* RST high before the arm: counted from the arm, and marked so. */
    model_reset(5000u, 4800000u, 200u, 300u);
    CHECK(pico2_start(&ops));
    CHECK(link_under_test.by_level && link_under_test.rose_us == (uint32_t)m.armed_at + 1u);
    CHECK(m.sent_len > 0u && link_under_test.atr_after_us < m.sent_at[0] - m.armed_at);
    CHECK(m.sent_len > 0u && m.sent_at[0] - m.armed_at - link_under_test.atr_after_us < 5u);
    CHECK(strncmp(m.last_event, "arm>ATR ", 8u) == 0);
    /* A second rise (a warm reset) is counted from its own edge. */
    model_reset(5000u, 4800000u, 200u, 300u);
    m.rst_fall = 5000u + 50000u;
    m.rst_rise2 = 5000u + 80000u;
    CHECK(pico2_start(&ops));
    CHECK(!link_under_test.by_level && link_under_test.rose_us == (uint32_t)m.rst_rise2);
    CHECK(link_under_test.atr_after_us >= PICO2_CLOCK_WINDOW_US && link_under_test.atr_after_us < PICO2_CLOCK_WINDOW_US + 300u);
}

void test_pico2_start(void); /* tests/test_main.c */
void test_pico2_start(void)
{
    test_clock_window();
    test_selftest_gate();
    test_rst_high_at_start();
    test_rst_edge_during_mount();
    test_first_atr_wait();
    test_rst_to_atr_time();
    test_pps_after_atr();
    test_pps_t1_during_start();
    test_header_held();
    test_rst_falls_during_start();
    test_mute_and_no_clock();
    test_atr_against_card();
    test_start_writes();
}
