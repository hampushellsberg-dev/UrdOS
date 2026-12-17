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

/* UrdOS on the Pico 2: the board's start and the contacts' answer to a reset (start.h). */
#include "start.h"

#include <stdio.h>
#include <string.h>

#include "urdos/card.h"

/* Clock cycles of an etu before any PPS: F = 372, D = 1 (TS 102 221 v18.4 clause 6.3.2, the ATR's TA1 '11'). */
#define ETU_DEFAULT 372u

/*
 * In the release build the contacts' code runs from RAM, as contact.c's CONTACT_FUNC and the core's
 * T0_RAM (core/src/iso_t0.c): the edge's handler and the poll the store's operations call between them.
 */
#if defined(URDOS_PICO2_RELEASE) && URDOS_PICO2_RELEASE
#define START_RAM(name) __attribute__((section(".time_critical." #name))) name
#else
#define START_RAM(name) name
#endif

uint32_t pico2_clock_hz(uint16_t before, uint16_t after, uint64_t elapsed_us)
{
    /* The difference of two 16-bit readings is the count only while fewer than 65 536 edges came between them. */
    if (elapsed_us == 0u || elapsed_us > PICO2_CLOCK_WINDOW_MAX_US) {
        return 0u;
    }
    return (uint32_t)((uint64_t)(uint16_t)(after - before) * 1000000u / elapsed_us);
}

bool pico2_selftest_allowed(bool vbus, bool rst, bool clock_running)
{
    return vbus && !rst && !clock_running;
}

bool pico2_first_atr_awaited(bool vbus, bool rst, bool clock_running)
{
    return !vbus || rst || clock_running;
}

static void say(pico2_link *link, const char *what)
{
    if (link->io->event != NULL) {
        link->io->event(link->io->ctx, what);
    }
}

void pico2_link_init(pico2_link *link, const pico2_contacts *io, const urdos_features *offer, urdos_t0 *t0)
{
    memset(link, 0, sizeof(*link));
    link->io = io;
    link->offer = offer;
    link->t0 = t0;
}

void pico2_link_armed(pico2_link *link)
{
    if (link->io->rst(link->io->ctx)) {
        link->due = true;
        /* RST rose before this moment: the time to the ATR is counted from here, a lower bound. */
        link->rose_us = (uint32_t)link->io->now_us(link->io->ctx);
        link->by_level = true;
    }
}

void START_RAM(pico2_link_rose)(pico2_link *link, uint32_t at_us)
{
    link->due = true;
    link->rose_us = at_us;
    link->by_level = false;
}

bool START_RAM(pico2_link_due)(const pico2_link *link)
{
    return link->due && link->io->rst(link->io->ctx);
}

static void wait_us(const pico2_contacts *io, uint64_t us)
{
    uint64_t from = io->now_us(io->ctx);

    while (io->now_us(io->ctx) - from < us) {
    }
}

/* The clock measured and the I/O line looked at; PICO2_ATR_SENT: an ATR may go now. */
static pico2_atr_result look(pico2_link *link)
{
    const pico2_contacts *io = link->io;
    uint16_t before;
    uint64_t from;
    uint64_t elapsed;
    unsigned i;

    link->due = false;
    pico2_link_end(link);
    /* A fresh window, wherever RST rose: a count from the rise would wrap past 65 536 edges (13 ms at 5 MHz). */
    before = io->clock(io->ctx);
    from = io->now_us(io->ctx);
    while ((elapsed = io->now_us(io->ctx) - from) < PICO2_CLOCK_WINDOW_US) {
    }
    link->hz = pico2_clock_hz(before, io->clock(io->ctx), elapsed);
    if (link->hz < PICO2_CLK_MIN_HZ || link->hz > PICO2_CLK_MAX_HZ) {
        (void)snprintf(link->line, sizeof(link->line), "RST, no CLK (%lu Hz)", (unsigned long)link->hz);
        say(link, link->line);
        return PICO2_ATR_NO_CLOCK;
    }
    /*
     * The reader's pull-up has to be seen on I/O before the ATR. At class C (1.8 V) it is below this board's VIH, and a
     * character sent then could never be seen to end: the card stays silent instead, and a terminal that follows TS 102
     * 221 v18.4 clause 6.2.0 ("If no ATR is received, the UICC shall be deactivated and activated with the next higher
     * class") comes back at class B.
     */
    for (i = 0u; i < PICO2_IO_LOOKS; i++) {
        if (!io->io(io->ctx)) {
            (void)snprintf(link->line, sizeof(link->line), "I/O low: mute %lu.%02luM", (unsigned long)(link->hz / 1000000u),
                           (unsigned long)(link->hz / 10000u % 100u));
            say(link, link->line);
            return PICO2_ATR_MUTE;
        }
        wait_us(io, PICO2_IO_LOOK_US);
    }
    return PICO2_ATR_SENT;
}

/* The ATR in link->atr sent at the default speed. */
static pico2_atr_result send_atr(pico2_link *link)
{
    const pico2_contacts *io = link->io;

    io->speed(io->ctx, ETU_DEFAULT, link->hz);
    link->atr_after_us = (uint32_t)io->now_us(io->ctx) - link->rose_us;
    if (link->atr_len == 0u || !io->send(io->ctx, link->atr, link->atr_len, false)) {
        say(link, "ATR stuck");
        return PICO2_ATR_STUCK;
    }
    link->answered = true;
    link->atrs++;
    (void)snprintf(link->line, sizeof(link->line), "ATR  CLK %lu.%02lu MHz", (unsigned long)(link->hz / 1000000u),
                   (unsigned long)(link->hz / 10000u % 100u));
    say(link, link->line);
    /* RST to the ATR's first character; "arm>" when RST was high before the contacts were armed (a lower bound). */
    (void)snprintf(link->line, sizeof(link->line), "%s>ATR %lu us", link->by_level ? "arm" : "RST",
                   (unsigned long)link->atr_after_us);
    say(link, link->line);
    return PICO2_ATR_SENT;
}

/*
 * Before the store is mounted the ATR is built from the board's features alone; once the card is
 * started it is the card's own, which says the same for a card on its platform (pico2_atr_matches).
 */
pico2_atr_result pico2_link_answer(pico2_link *link, bool cold)
{
    pico2_atr_result looked = look(link);

    if (looked != PICO2_ATR_SENT) {
        return looked;
    }
    link->atr_len = urdos_t0_atr_offer_with(link->t0, link->offer, link->interfaces, cold, link->atr, sizeof(link->atr));
    return send_atr(link);
}

pico2_atr_result pico2_link_answer_card(pico2_link *link, urdos_card *card, bool cold)
{
    pico2_atr_result looked = look(link);

    if (looked != PICO2_ATR_SENT) {
        return looked;
    }
    link->atr_len = urdos_t0_atr_first(link->t0, card, cold, link->atr, sizeof(link->atr));
    return send_atr(link);
}

void pico2_link_end(pico2_link *link)
{
    if (link->holding) {
        link->io->hold(link->io->ctx, false);
        link->holding = false;
    }
    link->answered = false;
    link->t1_pending_len = 0u;
    link->t1_pending_parity = 0u;
}

void START_RAM(pico2_link_poll)(pico2_link *link)
{
    const pico2_contacts *io = link->io;
    int c;

    if (pico2_link_due(link)) {
        (void)pico2_link_answer(link, true);
        return;
    }
    if (!link->answered) {
        return;
    }
    if (!io->rst(io->ctx)) {
        /* A deactivation, or the first half of a warm reset: the next rise is answered again (cold: no card yet). */
        pico2_link_end(link);
        say(link, "RST low");
        return;
    }
    while (!link->holding && (c = io->receive(io->ctx)) >= 0) {
        bool speed = false;
        size_t n;

        if (link->t0->protocol == 1u) {
            /*
             * T = 1 since this start's PPS: a block's characters wait for the card (the session gives them to the core);
             * one block's worth, the rest dropped, which makes that block invalid (its CWT runs out, clause 7.2.3.1.3).
             */
            if (link->t1_pending_len < PICO2_T1_PENDING_MAX) {
                if ((c & PICO2_PARITY_ERROR) != 0 && link->t1_pending_parity == 0u) {
                    link->t1_pending_parity = (uint16_t)(link->t1_pending_len + 1u);
                }
                link->t0->apdu[link->t1_pending_len++] = (uint8_t)c;
            }
            continue;
        }
        n = urdos_t0_take_offer(link->t0, (uint8_t)c, link->out, sizeof(link->out), &speed);

        if (n != 0u) {
            /* A PPS answered from the ATR's offer (urdos_t0_atr_offer): no card is needed for it. */
            if (!io->send(io->ctx, link->out, n, true)) {
                say(link, "PPS stuck");
                pico2_link_end(link);
                return;
            }
            if (speed) {
                io->speed(io->ctx, urdos_t0_etu_clocks(link->t0), link->hz);
            }
        }
        if (urdos_t0_held(link->t0)) {
            /* A header whole and no card to run it: NULL procedure bytes until the card is there. */
            io->hold(io->ctx, true);
            link->holding = true;
        }
    }
}

bool pico2_start(const pico2_start_ops *ops)
{
    bool mounted;

    ops->arm(ops->ctx);
    /* An RST already high, or one that rose since: its ATR before anything slow. */
    ops->poll(ops->ctx);
    /*
     * With a reader there or on its way, its first ATR before the mount (PICO2_FIRST_ATR_WAIT_US): no flash
     * erase, with the interrupts off, stands between that RST and its ATR, and a start that recovers the store is not cut
     * by the reader's deactivation at every activation. A PPS and a header are served meanwhile as during the mount.
     */
    if (pico2_first_atr_awaited(ops->vbus(ops->ctx), ops->rst(ops->ctx), ops->clock_running(ops->ctx))) {
        uint64_t from = ops->now_us(ops->ctx);

        while (!ops->atr_sent(ops->ctx) && ops->now_us(ops->ctx) - from < PICO2_FIRST_ATR_WAIT_US) {
            ops->poll(ops->ctx);
        }
    }
    mounted = ops->mount(ops->ctx);
    ops->poll(ops->ctx);
    ops->card(ops->ctx);
    ops->poll(ops->ctx);
    if (pico2_selftest_allowed(ops->vbus(ops->ctx), ops->rst(ops->ctx), ops->clock_running(ops->ctx))) {
        ops->selftest(ops->ctx);
    }
    return mounted;
}

bool pico2_atr_matches(const urdos_card *card, const urdos_features *offer, uint8_t interfaces)
{
    uint8_t own[URDOS_ATR_MAX];
    uint8_t sent[URDOS_ATR_MAX];
    size_t own_len = urdos_card_atr(card, own, sizeof(own));
    size_t sent_len = urdos_atr_build_offer(offer, (uint8_t)(interfaces & (URDOS_ATR_T1 | URDOS_ATR_LSI)), sent, sizeof(sent));

    return own_len != 0u && own_len == sent_len && memcmp(own, sent, own_len) == 0;
}
