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


/* UrdOS on the Pico 2: the card on its contacts (contact.h). */
#include "contact.h"

#include <stdio.h>
#include <string.h>

#include "hardware/clocks.h"
#include "hardware/gpio.h"
#include "hardware/irq.h"
#include "hardware/pio.h"
#include "hardware/pwm.h"
#include "hardware/sync.h"
#include "pico/time.h"

#include "board.h"
#include "contact.pio.h"
#include "start.h"
#include "t1_port.h"
#include "urdos/atr.h"
#include "urdos/iso_t0.h"
#include "urdos/iso_t1.h"

#define PIN_IO 4u
#define PIN_CLK 1u
#define PIN_RST 2u
/* USB's VBUS through the Pico 2's divider (Pico 2 datasheet page 16; the SDK's PICO_VBUS_PIN of boards/pico2.h). */
#define PIN_VBUS 24u
#define CYCLES_PER_ETU 8u
/*
 * A NULL procedure byte ('60', TS 102 221 v18.4 Table 7.1) every 50 ms while a command runs, or while the start holds a
 * header (start.h). The work waiting time is 960 x WI x Fi / f with WI 10 (no TC2 in the ATR) and Fi 372 (TA1 '11'):
 * 0.71 s at 5 MHz (clause 7.2.2.1); a sector erase holds the interrupts off for 240 ms at most (board.h).
 */
#define NULL_PERIOD_MS 50
#define NULL_AFTER_US 100000u
#define REPEATS_MAX 5u
/* A character out takes 13 etu here; one that has not gone in 30 the line is held or the reader has gone: given up. */
#define CHARACTER_ETU_MAX 30u
/*
 * The longest the display's work between T = 1 blocks takes (contact_idle: one page of the
 * OLED, 129 octets and its window over I2C at 400 kHz, about 3.3 ms): it runs only where
 * the receiver's FIFO holds what can come meanwhile (t1_port.h pico2_t1_idle_allowed).
 */
#define T1_IDLE_US 4000u

/*
 * The release build (CMake URDOS_RELEASE) keeps the code of the characters in RAM, so that a
 * character never waits for the flash, and sleeps in its waits (__wfi) where the default build spins.
 */
#ifndef URDOS_PICO2_RELEASE
#define URDOS_PICO2_RELEASE 0
#endif
#if URDOS_PICO2_RELEASE
#define CONTACT_FUNC(name) __not_in_flash_func(name)
#else
#define CONTACT_FUNC(name) name
#endif

static PIO g_pio = pio0;
static uint g_rx;
static uint g_tx;
static uint g_rx_offset;
static uint g_tx_offset;
/* The receiver of T = 1 (contact.pio t1_rx), a third state machine; T = 0's two are as they were. */
static uint g_rx1;
static uint g_rx1_offset;
static uint g_slice;
static volatile bool g_busy;
static volatile uint64_t g_busy_us;
static volatile bool g_tx_mode;
static volatile uint32_t g_nulls;
static bool g_powered;
static bool g_starting;
static uint16_t g_seen_count;
static uint64_t g_seen_us;
static uint32_t g_freq;
static uint32_t g_etu_clocks;
static urdos_t0 g_t0;
static uint8_t g_send[URDOS_T0_SEND_MAX];
static pico2_link g_link;
static const urdos_contact_hooks *g_hooks;
/*
 * T = 1 after a PPS that selected it, the core's block layer (urdos/iso_t1.h) and the port's times (t1_port.h).
 * No buffer of its own (to spare the RAM): T = 1 runs only after T = 0's part of the session is over, so it
 * borrows T = 0's. The C-APDU (a short one: extended length is not offered on the board, its ATR bit being
 * ISO/IEC 7816-4's, coverage row C1) goes into the start's PPS buffer g_link.out, the R-APDU into the T = 0
 * engine's g_t0.response, and the block out into g_send, which the timer's S(WTX request) also uses: that one
 * goes out whole from inside the interrupt while the command runs, before the core writes its answer there.
 */
static urdos_t1 g_t1;
static pico2_t1 g_t1p;
static volatile bool g_t1_on;
#define g_t1_send g_send
_Static_assert(sizeof(g_send) >= URDOS_T1_BLOCK_MAX, "a block of T = 1 fits T = 0's send buffer");
_Static_assert(sizeof(((urdos_t0 *)0)->response) >= URDOS_RESPONSE_MAX + 2u, "an R-APDU fits T = 0's response buffer");
_Static_assert(sizeof(((pico2_link *)0)->out) >= URDOS_COMMAND_MAX, "a C-APDU fits the link's buffer");

static void CONTACT_FUNC(on_rst)(uint gpio, uint32_t events)
{
    if (gpio == PIN_RST && (events & GPIO_IRQ_EDGE_RISE) != 0u) {
        pico2_link_rose(&g_link, time_us_32()); /* inline: a register read, no call to flash */
    }
}

/* Start, 8 data bits from the least significant, even parity (clause 7.2.1.0); inverted for the open-drain pin. */
static uint32_t CONTACT_FUNC(frame_of)(uint8_t octet)
{
    uint32_t frame = (uint32_t)octet << 1;

    if ((__builtin_popcount(octet) & 1) != 0) {
        frame |= 1u << 9;
    }
    return ~frame & 0x3FFu;
}

static void set_speed(uint32_t etu_clocks)
{
    float div = (float)clock_get_hz(clk_sys) * (float)etu_clocks / ((float)CYCLES_PER_ETU * (float)g_freq);

    g_etu_clocks = etu_clocks;
    pio_sm_set_clkdiv(g_pio, g_rx, div);
    pio_sm_set_clkdiv(g_pio, g_tx, div);
    pio_sm_set_clkdiv(g_pio, g_rx1, div);
}

static uint32_t CONTACT_FUNC(etu_us)(void)
{
    return (uint32_t)((uint64_t)g_etu_clocks * 1000000u / g_freq) + 1u;
}

static void CONTACT_FUNC(release)(uint sm)
{
    pio_sm_set_pins_with_mask(g_pio, sm, 0u, 1u << PIN_IO);
    pio_sm_set_pindirs_with_mask(g_pio, sm, 0u, 1u << PIN_IO);
}

/* The receiver in use: T = 1's once a PPS selected it (the core's urdos_t0.protocol), else T = 0's. */
static bool CONTACT_FUNC(t1_line)(void)
{
    return g_t0.protocol == 1u;
}

static uint CONTACT_FUNC(rx_sm)(void)
{
    return t1_line() ? g_rx1 : g_rx;
}

static void CONTACT_FUNC(rx_on)(void)
{
    uint sm = rx_sm();

    pio_sm_set_enabled(g_pio, g_tx, false);
    g_tx_mode = false;
    pio_sm_set_enabled(g_pio, g_rx, false);
    pio_sm_set_enabled(g_pio, g_rx1, false);
    pio_sm_clear_fifos(g_pio, sm);
    pio_sm_restart(g_pio, sm);
    pio_sm_clkdiv_restart(g_pio, sm);
    release(sm);
    pio_sm_exec(g_pio, sm, pio_encode_jmp((sm == g_rx1) ? g_rx1_offset : g_rx_offset));
    pio_sm_set_enabled(g_pio, sm, true);
}

static void CONTACT_FUNC(tx_on)(void)
{
    pio_sm_set_enabled(g_pio, g_rx, false);
    pio_sm_set_enabled(g_pio, g_rx1, false);
    pio_sm_set_enabled(g_pio, g_tx, false);
    pio_sm_clear_fifos(g_pio, g_tx);
    pio_sm_restart(g_pio, g_tx);
    pio_sm_clkdiv_restart(g_pio, g_tx);
    release(g_tx);
    pio_sm_exec(g_pio, g_tx, pio_encode_jmp(g_tx_offset));
    pio_sm_set_enabled(g_pio, g_tx, true);
    g_tx_mode = true;
}

/* The session goes on: RST high and not risen again (a warm reset that came and went). */
static bool CONTACT_FUNC(live)(void)
{
    return gpio_get(PIN_RST) && !g_link.due;
}

/* The state machines stopped and emptied, the line let go: nothing of an answer is left for the next activation. */
static void CONTACT_FUNC(stop_all)(void)
{
    pio_sm_set_enabled(g_pio, g_rx, false);
    pio_sm_set_enabled(g_pio, g_rx1, false);
    pio_sm_set_enabled(g_pio, g_tx, false);
    pio_sm_clear_fifos(g_pio, g_rx);
    pio_sm_clear_fifos(g_pio, g_rx1);
    pio_sm_clear_fifos(g_pio, g_tx);
    pio_sm_restart(g_pio, g_rx);
    pio_sm_restart(g_pio, g_rx1);
    pio_sm_restart(g_pio, g_tx);
    release(g_rx);
    release(g_tx);
    g_tx_mode = false;
}

/*
 * A block of T = 1 out (TS 102 221 v18.4 clause 7.2.3): the frames put ahead into the sender's FIFO, so that the
 * characters follow at its 13 etu (inside CWT, 43 etu with CWI 5); its sample at 11 etu is taken and not looked at,
 * since T = 1 has no error signal and nothing is sent again (clause 7.2.3.4: an R-block asks for a block again).
 * The receiver is on again as soon as the last character's sample is in, well before the terminal's BGT of 22 etu
 * ends. False when a character could not go within CHARACTER_ETU_MAX or the session ended: the caller stops.
 */
static bool CONTACT_FUNC(t1_send)(const uint8_t *octets, size_t n)
{
    size_t put = 0u;
    size_t done = 0u;
    uint64_t limit;

    tx_on();
    limit = time_us_64() + (uint64_t)CHARACTER_ETU_MAX * etu_us();
    while (done < n) {
        if (put < n && !pio_sm_is_tx_fifo_full(g_pio, g_tx)) {
            pio_sm_put(g_pio, g_tx, frame_of(octets[put++]));
            continue;
        }
        if (!pio_sm_is_rx_fifo_empty(g_pio, g_tx)) {
            (void)pio_sm_get(g_pio, g_tx);
            done++;
            limit = time_us_64() + (uint64_t)CHARACTER_ETU_MAX * etu_us();
            continue;
        }
        if (time_us_64() > limit || !live()) {
            stop_all();
            return false;
        }
    }
    rx_on();
    return true;
}

/*
 * One character out, repeated while the terminal signals a parity error (clause 7.2.2.4). False when it cannot go: the
 * line held low past CHARACTER_ETU_MAX, or the session ended (RST); the caller then stops.
 */
static bool CONTACT_FUNC(send_octet)(uint8_t octet)
{
    uint32_t repeat;

    for (repeat = 0u; repeat < REPEATS_MAX; repeat++) {
        uint64_t limit = time_us_64() + (uint64_t)CHARACTER_ETU_MAX * etu_us();

        pio_sm_put(g_pio, g_tx, frame_of(octet));
        while (pio_sm_is_rx_fifo_empty(g_pio, g_tx)) {
            if (time_us_64() > limit || !live()) {
                return false;
            }
        }
        if ((pio_sm_get(g_pio, g_tx) >> 31) != 0u) {
            return true;
        }
    }
    return true;
}

/* While a command runs, or the start holds a header: NULL procedure bytes, so that the work waiting time does not run out. */
static bool CONTACT_FUNC(null_tick)(repeating_timer_t *timer)
{
    (void)timer;
    /*
     * In T = 1 no NULL byte exists; a command that has run half of BWT gets the S(WTX request) of clause 7.2.3.1.6,
     * sent from here while the command runs (t1_port.h pico2_t1_wtx_due). The receiver is on again after it, for
     * the terminal's S(WTX response), which the core takes once the command is done (its block held till then).
     */
    if (g_t1_on) {
        size_t n = pico2_t1_wtx_due(&g_t1p, time_us_64(), g_t1_send, sizeof(g_t1_send));

        if (n != 0u) {
            (void)t1_send(g_t1_send, n);
        }
        return true;
    }
    /* Only once a command has run 100 ms: never between the characters of a header or of a PPS. */
    if (g_busy && time_us_64() - g_busy_us > NULL_AFTER_US) {
        if (!g_tx_mode) {
            tx_on();
        }
        while (!pio_sm_is_rx_fifo_empty(g_pio, g_tx)) {
            (void)pio_sm_get(g_pio, g_tx);
        }
        if (pio_sm_is_tx_fifo_empty(g_pio, g_tx)) {
            pio_sm_put(g_pio, g_tx, frame_of(0x60u));
            g_nulls++;
        }
    }
    return true;
}

/* ---- the contacts as start.h sees them ---- */

static bool hal_rst(void *ctx)
{
    (void)ctx;
    return gpio_get(PIN_RST);
}

static bool hal_io(void *ctx)
{
    (void)ctx;
    return gpio_get(PIN_IO);
}

static uint64_t hal_now(void *ctx)
{
    (void)ctx;
    return time_us_64();
}

static uint16_t hal_clock(void *ctx)
{
    (void)ctx;
    return (uint16_t)pwm_get_counter(g_slice);
}

static void hal_speed(void *ctx, uint32_t etu_clocks, uint32_t hz)
{
    (void)ctx;
    g_freq = hz;
    set_speed(etu_clocks);
}

static bool hal_send(void *ctx, const uint8_t *octets, size_t n, bool after_terminal)
{
    size_t i;

    (void)ctx;
    if (after_terminal) {
        /* 12 etu at least between leading edges (clause 7.2.2.1): the terminal's character ended at about 10.5. */
        sleep_us(3u * etu_us());
    }
    tx_on();
    for (i = 0u; i < n; i++) {
        if (!send_octet(octets[i])) {
            stop_all();
            return false;
        }
    }
    rx_on();
    return true;
}

static int hal_receive(void *ctx)
{
    uint sm = rx_sm();

    (void)ctx;
    while (!g_tx_mode && !pio_sm_is_rx_fifo_empty(g_pio, sm)) {
        uint32_t word = pio_sm_get(g_pio, sm);

        /* T = 1 after this start's PPS: every character, a wrong parity flagged (start.h PICO2_PARITY_ERROR). */
        if (sm == g_rx1) {
            uint8_t octet;

            return pico2_t1_word(word, &octet) ? (PICO2_PARITY_ERROR | (int)octet) : (int)octet;
        }

        /* A parity error: the PIO signalled it, the terminal sends the character again. */
        if ((word >> 31) == 0u) {
            return (int)(uint8_t)(word >> 22);
        }
    }
    return -1;
}

static void hal_hold(void *ctx, bool on)
{
    uint32_t saved;

    (void)ctx;
    if (on) {
        g_nulls = 0u;
        g_busy_us = time_us_64();
        g_busy = true;
        return;
    }
    saved = save_and_disable_interrupts();
    g_busy = false;
    restore_interrupts(saved);
    stop_all();
}

static void hal_event(void *ctx, const char *what)
{
    (void)ctx;
    if (g_hooks != NULL && g_hooks->event != NULL) {
        g_hooks->event(g_hooks->ctx, what);
    }
}

static const pico2_contacts g_contacts = {
    NULL, hal_rst, hal_io, hal_now, hal_clock, hal_speed, hal_send, hal_receive, hal_hold, hal_event,
};

void urdos_contact_arm(const urdos_features *offer, const urdos_contact_hooks *hooks)
{
    static repeating_timer_t timer;
    pio_sm_config c;
    pwm_config pc = pwm_get_default_config();

    g_hooks = hooks;
    g_starting = true;
    pico2_link_init(&g_link, &g_contacts, offer, &g_t0);
    /* The ATR of the start offers T = 1 beside T = 0, as the card's own does (main.c card_setup). */
    g_link.interfaces = PICO2_INTERFACES;
    gpio_init(PIN_VBUS);
    gpio_set_dir(PIN_VBUS, GPIO_IN);
    gpio_init(PIN_RST);
    gpio_set_dir(PIN_RST, GPIO_IN);
    gpio_pull_down(PIN_RST);
    /* The reader's clock counted on PWM slice 0, its B input being GP1 (RP2350 datasheet GPIO function table, F4 PWM0 B). */
    g_slice = pwm_gpio_to_slice_num(PIN_CLK);
    gpio_set_function(PIN_CLK, GPIO_FUNC_PWM);
    gpio_pull_down(PIN_CLK);
    pwm_config_set_clkdiv_mode(&pc, PWM_DIV_B_RISING);
    pwm_config_set_clkdiv(&pc, 1.0f);
    pwm_config_set_wrap(&pc, 0xFFFFu);
    pwm_init(g_slice, &pc, true);

    pio_gpio_init(g_pio, PIN_IO);
    gpio_disable_pulls(PIN_IO);
    g_rx = (uint)pio_claim_unused_sm(g_pio, true);
    g_tx = (uint)pio_claim_unused_sm(g_pio, true);
    g_rx1 = (uint)pio_claim_unused_sm(g_pio, true);
    g_rx_offset = pio_add_program(g_pio, &t0_rx_program);
    g_tx_offset = pio_add_program(g_pio, &t0_tx_program);
    g_rx1_offset = pio_add_program(g_pio, &t1_rx_program);

    c = t0_rx_program_get_default_config(g_rx_offset);
    sm_config_set_in_pins(&c, PIN_IO);
    sm_config_set_jmp_pin(&c, PIN_IO);
    sm_config_set_set_pins(&c, PIN_IO, 1);
    sm_config_set_in_shift(&c, true, false, 32);
    sm_config_set_fifo_join(&c, PIO_FIFO_JOIN_RX);
    pio_sm_init(g_pio, g_rx, g_rx_offset, &c);
    release(g_rx);

    c = t0_tx_program_get_default_config(g_tx_offset);
    sm_config_set_out_pins(&c, PIN_IO, 1);
    sm_config_set_set_pins(&c, PIN_IO, 1);
    sm_config_set_in_pins(&c, PIN_IO);
    sm_config_set_out_shift(&c, true, false, 32);
    sm_config_set_in_shift(&c, true, false, 32);
    pio_sm_init(g_pio, g_tx, g_tx_offset, &c);
    release(g_tx);

    /* T = 1's receiver reads the line and never drives it (no set pins); its FIFO joined, 8 characters. */
    c = t1_rx_program_get_default_config(g_rx1_offset);
    sm_config_set_in_pins(&c, PIN_IO);
    sm_config_set_jmp_pin(&c, PIN_IO);
    sm_config_set_in_shift(&c, true, false, 32);
    sm_config_set_fifo_join(&c, PIO_FIFO_JOIN_RX);
    pio_sm_init(g_pio, g_rx1, g_rx1_offset, &c);

    (void)add_repeating_timer_ms(NULL_PERIOD_MS, null_tick, NULL, &timer);
    g_seen_us = time_us_64();
    g_seen_count = (uint16_t)pwm_get_counter(g_slice);
    /*
     * RST's edge first, then its level: the SDK clears a stale edge when it enables one
     * (gpio_set_irq_enabled), so an RST the reader raised before this line is seen only by its level.
     */
    gpio_set_irq_enabled_with_callback(PIN_RST, GPIO_IRQ_EDGE_RISE, true, on_rst);
    pico2_link_armed(&g_link);
}

void urdos_contact_poll(void)
{
    if (g_starting) {
        pico2_link_poll(&g_link);
    }
}

void urdos_contact_started(void)
{
    g_starting = false;
}

void urdos_contact_quiet(void)
{
    uint32_t saved = save_and_disable_interrupts();

    g_starting = false;
    g_busy = false;
    restore_interrupts(saved);
    gpio_set_irq_enabled(PIN_RST, GPIO_IRQ_EDGE_RISE, false);
    g_link.due = false;
    g_link.answered = false;
    g_link.holding = false;
    stop_all();
}

bool urdos_contact_clock_running(void)
{
    uint16_t before = (uint16_t)pwm_get_counter(g_slice);

    sleep_us(100u);
    return (uint16_t)pwm_get_counter(g_slice) != before;
}

bool urdos_contact_rst(void)
{
    return gpio_get(PIN_RST);
}

bool urdos_contact_vbus(void)
{
    return gpio_get(PIN_VBUS);
}

bool urdos_contact_due(void)
{
    return pico2_link_due(&g_link);
}

bool urdos_contact_answered(void)
{
    return g_link.answered && gpio_get(PIN_RST);
}

bool urdos_contact_atr_sent(void)
{
    return g_link.atrs != 0u;
}

uint32_t urdos_contact_rst_to_atr(bool *from_arm)
{
    *from_arm = g_link.atrs != 0u && g_link.by_level;
    return (g_link.atrs != 0u) ? g_link.atr_after_us : 0u;
}

bool urdos_contact_deactivated(void)
{
    uint16_t count = (uint16_t)pwm_get_counter(g_slice);
    uint64_t now = time_us_64();

    if (count != g_seen_count) {
        g_seen_count = count;
        g_seen_us = now;
        return false;
    }
    /* No clock for 10 ms with RST low: the contacts are deactivated (clause 6.1). */
    if (g_powered && !gpio_get(PIN_RST) && now - g_seen_us > 10000u) {
        g_powered = false;
        return true;
    }
    return false;
}

void urdos_contact_wait(void)
{
    uint32_t saved = save_and_disable_interrupts();

    /* An interrupt that comes between the look and the sleep still ends the sleep: it is pending (PRIMASK set). */
    if (!g_link.due) {
        __wfi();
    }
    restore_interrupts(saved);
}

#if URDOS_PICO2_RELEASE
/* The receiver's FIFO no longer empty: the interrupt only ends a __wfi, its source is masked until the next wait. */
static void CONTACT_FUNC(on_rx)(void)
{
    pio_set_irq0_source_enabled(g_pio, (enum pio_interrupt_source)(pis_sm0_rx_fifo_not_empty + g_rx), false);
    pio_set_irq0_source_enabled(g_pio, (enum pio_interrupt_source)(pis_sm0_rx_fifo_not_empty + g_rx1), false);
}
#endif

/* Release build: sleep until a character, RST's edge or the timer; the default build spins. */
static void CONTACT_FUNC(wait_character)(void)
{
#if URDOS_PICO2_RELEASE
    static bool hooked;
    uint32_t saved;

    if (!hooked) {
        irq_set_exclusive_handler(PIO0_IRQ_0, on_rx);
        irq_set_enabled(PIO0_IRQ_0, true);
        hooked = true;
    }
    saved = save_and_disable_interrupts();
    pio_set_irq0_source_enabled(g_pio, (enum pio_interrupt_source)(pis_sm0_rx_fifo_not_empty + rx_sm()), true);
    if (pio_sm_is_rx_fifo_empty(g_pio, rx_sm()) && !g_link.due && gpio_get(PIN_RST)) {
        __wfi();
    }
    restore_interrupts(saved);
#else
    tight_loop_contents();
#endif
}

/*
 * What the card sends after a character (or after a header the start held), out on the line: the NULL procedure bytes
 * stopped first, and after them the answer. False when the session is to end.
 */
static bool CONTACT_FUNC(answer)(size_t n, bool speed, const urdos_contact_hooks *hooks)
{
    char line[22];
    uint32_t saved = save_and_disable_interrupts();
    bool nulls;
    size_t i;

    g_busy = false;
    nulls = g_tx_mode;
    restore_interrupts(saved);
    if (n == 0u) {
        if (nulls) {
            rx_on();
        }
        return true;
    }
    if (!live()) {
        return false;
    }
    if (nulls) {
        /* The last NULL out and its sample taken before the answer. */
        while (!pio_sm_is_tx_fifo_empty(g_pio, g_tx)) {
            tight_loop_contents();
        }
        sleep_us(14u * etu_us());
        while (!pio_sm_is_rx_fifo_empty(g_pio, g_tx)) {
            (void)pio_sm_get(g_pio, g_tx);
        }
    } else {
        /* 12 etu at least between leading edges (clause 7.2.2.1): the terminal's character ended at about 10.5. */
        sleep_us(3u * etu_us());
        tx_on();
    }
    for (i = 0u; i < n; i++) {
        if (!send_octet(g_send[i])) {
            break;
        }
    }
    if (i < n) {
        if (hooks->event != NULL) {
            (void)snprintf(line, sizeof(line), "send %u/%u stuck IO%c", (unsigned)i, (unsigned)n, gpio_get(PIN_IO) ? 'H' : 'L');
            hooks->event(hooks->ctx, line);
        }
        return false;
    }
    if (speed) {
        set_speed(urdos_t0_etu_clocks(&g_t0));
    }
    /* Listening again before anything slower: the terminal's next character may follow at once. */
    rx_on();
    if (speed && hooks->event != NULL) {
        (void)snprintf(line, sizeof(line), "PPS  F %u D %u", (unsigned)g_t0.f, (unsigned)g_t0.d);
        hooks->event(hooks->ctx, line);
    }
    if (g_t0.done && hooks->command != NULL) {
        hooks->command(hooks->ctx, g_t0.apdu, g_t0.done_len, (uint16_t)((g_send[n - 2u] << 8) | g_send[n - 1u]));
    }
    return true;
}

/*
 * A block of the card out, BGT after the terminal's last character (TS 102 221 v18.4 clause 7.2.3.1.5,
 * t1_port.h pico2_t1_answer_at), and a command it ended shown. False when the session is to end.
 */
static bool CONTACT_FUNC(t1_answer)(size_t n, const urdos_contact_hooks *hooks)
{
    char line[22];
    uint64_t at = pico2_t1_answer_at(&g_t1p);

    while (time_us_64() < at) {
        if (!live()) {
            return false;
        }
    }
    if (!t1_send(g_t1_send, n)) {
        if (hooks->event != NULL) {
            (void)snprintf(line, sizeof(line), "T=1 send stuck IO%c", gpio_get(PIN_IO) ? 'H' : 'L');
            hooks->event(hooks->ctx, line);
        }
        return false;
    }
    if (g_t1.done && g_t1.resp_len >= 2u && hooks->command != NULL) {
        hooks->command(hooks->ctx, g_t1.apdu, g_t1.done_len,
                       (uint16_t)((g_t1.response[g_t1.resp_len - 2u] << 8) | g_t1.response[g_t1.resp_len - 1u]));
    }
    return true;
}

/*
 * T = 1 after a PPS that selected it (the start's or this session's), until RST falls or rises again: each
 * character to the core's block layer (urdos_t1_take) with its parity flag, the block it answers out after BGT, a
 * block cut by CWT answered with its R-block (urdos_t1_cut), a command given its S(WTX request) by the timer
 * (null_tick). The characters a block sent while the board started come first, in their order (start.c t1_pending).
 */
static void CONTACT_FUNC(t1_session)(urdos_card *card, const urdos_contact_hooks *hooks)
{
    char line[22];
    size_t n;

    uint16_t pending = g_link.t1_pending_len;

    /* The start's block first: out of g_t0.apdu before the link's buffer becomes the C-APDU's (both are T = 0's). */
    if (!urdos_t1_start(&g_t1, card, NULL, g_link.out, sizeof(g_link.out), g_t0.response, sizeof(g_t0.response))) {
        return;
    }
    pico2_t1_begin(&g_t1p, &g_t1, g_freq, g_etu_clocks, time_us_64());
    if (hooks->event != NULL) {
        (void)snprintf(line, sizeof(line), "T=1  F %u D %u", (unsigned)g_t0.f, (unsigned)g_t0.d);
        hooks->event(hooks->ctx, line);
    }
    g_t1_on = true;
    g_link.t1_pending_len = 0u;
    /* The kept blocks answered once, timed from when they came (t1_port.h pico2_t1_replay). */
    n = pico2_t1_replay(&g_t1p, g_t0.apdu, pending, g_link.t1_pending_parity, time_us_64(), g_t1_send, sizeof(g_t1_send));
    g_link.t1_pending_parity = 0u;
    if (n != 0u && !t1_answer(n, hooks)) {
        g_t1_on = false;
        return;
    }
    while (live()) {
        uint8_t octet;
        bool parity_error;

        if (pio_sm_is_rx_fifo_empty(g_pio, g_rx1)) {
            n = pico2_t1_quiet(&g_t1p, time_us_64(), g_t1_send, sizeof(g_t1_send));
            if (n != 0u) {
                if (!t1_answer(n, hooks)) {
                    break;
                }
                continue;
            }
            if (hooks->idle != NULL && urdos_t1_between(&g_t1) && pico2_t1_idle_allowed(&g_t1p, T1_IDLE_US)) {
                hooks->idle(hooks->ctx);
            }
            wait_character();
            continue;
        }
        parity_error = pico2_t1_word(pio_sm_get(g_pio, g_rx1), &octet);
        n = pico2_t1_char(&g_t1p, octet, parity_error, time_us_64(), g_t1_send, sizeof(g_t1_send));
        if (n != 0u && !t1_answer(n, hooks)) {
            break;
        }
    }
    g_t1_on = false;
}

void urdos_contact_session(urdos_card *card, const urdos_contact_hooks *hooks)
{
    g_hooks = hooks;
    /*
     * The ATR, unless the start sent the one of this activation (start.h: RST high since, no new rise): the card's own from
     * here on, cold or warm (start.h pico2_link_answer).
     */
    if ((g_link.due || !g_link.answered || !gpio_get(PIN_RST)) && pico2_link_answer_card(&g_link, card, !g_powered) != PICO2_ATR_SENT) {
        stop_all();
        return;
    }
    /* Powered from here: an ATR cut short started nothing, and the next activation is cold again. */
    urdos_t0_bind(&g_t0, card);
    urdos_t0_start(&g_t0);
    g_powered = true;
    /* The start's PPS selected T = 1: the session is T = 1's from here. */
    if (t1_line()) {
        t1_session(card, hooks);
    } else if (urdos_t0_held(&g_t0)) {
        bool speed = false;
        size_t n = urdos_t0_resume(&g_t0, g_send, sizeof(g_send), &speed);

        /* The NULL procedure bytes of the hold stop where the answer begins (answer). */
        g_link.holding = false;
        if (!answer(n, speed, hooks)) {
            g_link.answered = false;
            stop_all();
            return;
        }
    }
    while (live()) {
        uint32_t word;
        bool speed = false;
        size_t n;

        if (pio_sm_is_rx_fifo_empty(g_pio, g_rx)) {
            if (hooks->idle != NULL && urdos_t0_between(&g_t0)) {
                hooks->idle(hooks->ctx);
            }
            wait_character();
            continue;
        }
        word = pio_sm_get(g_pio, g_rx);
        if ((word >> 31) != 0u) {
            /* A parity error: the PIO signalled it, the terminal sends the character again. */
            continue;
        }
        g_nulls = 0u;
        g_busy_us = time_us_64();
        g_busy = true;
        n = urdos_t0_take(&g_t0, (uint8_t)(word >> 22), g_send, sizeof(g_send), &speed);
        if (!answer(n, speed, hooks)) {
            break;
        }
        /* A PPS to T = 1 answered (and its speed taken): the rest of the session is T = 1's. */
        if (t1_line()) {
            t1_session(card, hooks);
            break;
        }
    }
    g_link.answered = false;
    g_link.holding = false;
    g_busy = false;
    stop_all();
    if (hooks->event != NULL) {
        hooks->event(hooks->ctx, gpio_get(PIN_RST) ? "warm reset" : "RST low");
    }
}

/*
 * The character frame proven without a reader: the I/O line pulled up inside, the two state machines on it at once at
 * a fixed speed, every octet sent and taken back with a good parity, then one frame of a wrong parity, which the receiver
 * has to flag and signal and the sender to see. Only with USB's VBUS present (start.h pico2_selftest_allowed: never on
 * the terminal's own supply, whose I/O it would drive), RST low and no clock, and only where the line rises.
 */
bool urdos_contact_selftest(char *line, size_t cap)
{
    uint32_t value;
    uint32_t good = 0u;
    bool flagged = false;
    bool seen = false;

    if (!pico2_selftest_allowed(urdos_contact_vbus(), gpio_get(PIN_RST), urdos_contact_clock_running())) {
        (void)snprintf(line, cap, "loopback: not run");
        return false;
    }
    gpio_pull_up(PIN_IO);
    sleep_us(200u);
    if (!gpio_get(PIN_IO)) {
        gpio_disable_pulls(PIN_IO);
        (void)snprintf(line, cap, "loopback: I/O held low");
        return false;
    }
    g_freq = 4000000u;
    set_speed(372u);
    stop_all();
    rx_on();
    pio_sm_set_enabled(g_pio, g_tx, false);
    pio_sm_clear_fifos(g_pio, g_tx);
    pio_sm_restart(g_pio, g_tx);
    pio_sm_clkdiv_restart(g_pio, g_tx);
    pio_sm_exec(g_pio, g_tx, pio_encode_jmp(g_tx_offset));
    pio_sm_set_enabled(g_pio, g_tx, true);
    for (value = 0u; value < 257u; value++) {
        uint32_t frame = (value < 256u) ? frame_of((uint8_t)value) : (frame_of(0x5Au) ^ (1u << 9)); /* the last: parity wrong */
        uint64_t limit = time_us_64() + 20000u;
        uint32_t word;
        uint32_t sample;

        /* A reader that raises RST meanwhile ends the test: its ATR comes first. */
        if (gpio_get(PIN_RST)) {
            break;
        }
        pio_sm_put(g_pio, g_tx, frame);
        while ((pio_sm_is_rx_fifo_empty(g_pio, g_rx) || pio_sm_is_rx_fifo_empty(g_pio, g_tx)) && time_us_64() < limit) {
            tight_loop_contents();
        }
        if (pio_sm_is_rx_fifo_empty(g_pio, g_rx) || pio_sm_is_rx_fifo_empty(g_pio, g_tx)) {
            break;
        }
        word = pio_sm_get(g_pio, g_rx);
        sample = pio_sm_get(g_pio, g_tx);
        if (value < 256u) {
            good += ((uint8_t)(word >> 22) == value && (word >> 31) == 0u && (sample >> 31) != 0u) ? 1u : 0u;
        } else {
            flagged = (word >> 31) != 0u;
            seen = (sample >> 31) == 0u;
        }
    }
    stop_all();
    gpio_disable_pulls(PIN_IO);
    (void)snprintf(line, cap, "loopback %lu/256 %s", (unsigned long)good, (flagged && seen) ? "PE ok" : "PE NO");
    return good == 256u && flagged && seen;
}
