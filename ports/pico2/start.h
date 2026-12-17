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
 * UrdOS on the Pico 2: the board's start and the contacts' answer to a reset, as pure code. On the terminal's
 * supply contact C1 alone every activation is a cold start of the whole board, and the reader raises RST 400
 * clock cycles or more after its clock (TS 102 230-1 v17.3 clause 5.1.2.1.2.1), often before the firmware
 * runs; the ATR is owed within 40000 clock cycles of RST rising (clause 5.1.5.6.1.6: a terminal that receives
 * none waits at least 40 000 cycles, then deactivates; clause 5.1.4.4.2 b-2: a warm reset's at 39 990; 8 to 40
 * ms at 5 to 1 MHz), while the store's mount takes far longer. So the start goes in this order (pico2_start):
 *
 *   1. the contacts armed right after the SDK's start: RST's rising edge enabled, then its level read, so that an RST the
 *      reader raised before the firmware ran counts as a rise (pico2_link_armed);
 *   2. an ATR due answered at once: the reader's clock measured over a fresh window of 1 ms (a count of 16 bits never wraps
 *      in it, pico2_clock_hz), the I/O line seen high, the ATR built from the board's features (pico2_features) alone,
 *      before there is a store or a card (urdos_t0_atr_offer);
 *   3. with a reader there or on its way (no VBUS, or RST or the clock seen), up to 200 ms for its first ATR before the
 *      store is touched (pico2_first_atr_awaited, PICO2_FIRST_ATR_WAIT_US), so that no flash erase, with the
 *      interrupts off, stands between that RST and its ATR; the contacts served meanwhile as in 4;
 *   4. the store mounted, the platform and the card set up, with the contacts served at every page the store reads
 *      (pico2_link_poll): an ATR due answered, a PPS answered at once (it has no procedure byte to hold the terminal with:
 *      TS 102 230-1 v17.3 clause 6.5.4.2 step 4 owes the PPS response within 9600 etu), a command header that comes whole
 *      held, with NULL procedure bytes ('60', TS 102 221 v18.4 clause 7.2.2.3.1, Table 7.1) so that the work waiting time
 *      of clause 7.2.2.1 (960 x WI x Fi / f: 0.71 s at 5 MHz with WI 10 and Fi 372) does not run out, until the card runs
 *      it; RST falling ends the activation;
 *   5. the loopback self-test of the character frame, only with USB's VBUS present (GPIO24 on the Pico 2): it pulls the
 *      I/O line up inside and drives it, which a terminal's I/O never meets on the terminal's own supply.
 *
 * ports/pico2/contact.c gives the contacts (pico2_contacts) and main.c the steps (pico2_start_ops); tests/test_pico2_start.c
 * runs both on a model of the contacts with a clock of its own.
 */
#ifndef URDOS_PICO2_START_H
#define URDOS_PICO2_START_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/atr.h"
#include "urdos/features.h"
#include "urdos/iso_t0.h"
#include "urdos/iso_t1.h"

/* The window the reader's clock is counted over before the ATR: 1 000 to 5 000 cycles at 1 to 5 MHz, and at least the 400
 * a terminal waits after RST before it reads an ATR (TS 102 230-1 v17.3 clause 5.1.4.4.2 b-1). */
#define PICO2_CLOCK_WINDOW_US 1000u
/* The longest window a count of 16 bits measures at the fastest clock taken: 65 535 edges at 10 MHz. */
#define PICO2_CLOCK_WINDOW_MAX_US 6500u
/* The clock of TS 102 221 v18.4 clause 5 (1 to 5 MHz), with room: a count outside is no reader's clock. */
#define PICO2_CLK_MIN_HZ 500000u
#define PICO2_CLK_MAX_HZ 10000000u
/* The reader's pull-up has to be seen on I/O before the ATR: 20 looks, 5 us apart. */
#define PICO2_IO_LOOKS 20u
#define PICO2_IO_LOOK_US 5u
/*
 * How long the start waits for the first ATR before it mounts the store, when a reader is there or may be
 * (pico2_first_atr_awaited). The mount may erase the flash (a recovery after a power cut, an update's factory reset), and
 * an erase holds the interrupts off for up to 240 ms (the board's flash, tSE): an RST that rises then is answered after
 * it, past the window. TS 102 230-1 v17.3 bounds VCC to CLK and CLK to RST from below only; 200 ms is 25 times the
 * window at 5 MHz and five times at 1 MHz, and costs a board on a bench supply without reader lines 0.2 s of its start.
 */
#define PICO2_FIRST_ATR_WAIT_US 200000u

/* The clock's frequency from two readings of a 16-bit edge count `elapsed_us` apart; 0 for a window too long to count in. */
uint32_t pico2_clock_hz(uint16_t before, uint16_t after, uint64_t elapsed_us);
/* The loopback self-test may run: USB's VBUS present, RST low and the reader's clock stopped. */
bool pico2_selftest_allowed(bool vbus, bool rst, bool clock_running);
/* Whether the start waits for the first ATR before the mount: on the terminal's supply (no VBUS), or with RST or the
 * reader's clock seen; not on USB with neither, where no reader is there to wait for. */
bool pico2_first_atr_awaited(bool vbus, bool rst, bool clock_running);

/* What the contacts give the start (ports/pico2/contact.c on the board, a model in the tests). */
typedef struct {
    void *ctx;
    bool (*rst)(void *ctx);         /* RST's level now */
    bool (*io)(void *ctx);          /* the I/O line's level now */
    uint64_t (*now_us)(void *ctx);  /* microseconds, never wrapping */
    uint16_t (*clock)(void *ctx);   /* the reader's clock edges counted, 16 bits */
    /* The speed of the characters: etu_clocks clock cycles an etu at `hz`. */
    void (*speed)(void *ctx, uint32_t etu_clocks, uint32_t hz);
    /* Characters out, then the receiver on again; `after_terminal`: 12 etu after the terminal's last character first
     * (clause 7.2.2.1). False when one could not go (the line held, RST fell). */
    bool (*send)(void *ctx, const uint8_t *octets, size_t n, bool after_terminal);
    /*
     * The next character the receiver took with a good parity, or -1. After a PPS that selected T = 1 the receiver of
     * T = 1 (no error signal), each character with its parity flag: the octet, plus PICO2_PARITY_ERROR when wrong.
     */
    int (*receive)(void *ctx);
    /* On: NULL procedure bytes owed from now, a header being held. Off: none. */
    void (*hold)(void *ctx, bool on);
    /* The display's line (NULL: none). */
    void (*event)(void *ctx, const char *what);
} pico2_contacts;

/* Receive's flag of a T = 1 character whose parity was wrong (TS 102 221 v18.4 clause 7.2.3.4.0: the block is invalid). */
#define PICO2_PARITY_ERROR 0x100

/*
 * The characters of T = 1 kept while the board starts, one block's worth (Table 7.3), in the T
 * = 0 engine's header buffer (urdos_t0.apdu), which T = 1 leaves unused: no RAM of their own.
 */
#define PICO2_T1_PENDING_MAX URDOS_T1_BLOCK_MAX
_Static_assert(sizeof(((urdos_t0 *)0)->apdu) >= PICO2_T1_PENDING_MAX, "a block of T = 1 fits the T = 0 header buffer");
/* The link's buffer for the start's PPS answer, which the session lends T = 1 as its C-APDU's memory (contact.c). */
#define PICO2_LINK_OUT_MAX ((URDOS_T0_SEND_MAX > URDOS_COMMAND_MAX) ? URDOS_T0_SEND_MAX : URDOS_COMMAND_MAX)

typedef enum {
    PICO2_ATR_SENT = 0,
    PICO2_ATR_NO_CLOCK, /* RST high without a clock in the window: no ATR */
    PICO2_ATR_MUTE,     /* the I/O line low (class C on this board's pins): no ATR, the terminal goes on to class B */
    PICO2_ATR_STUCK     /* a character of the ATR could not go */
} pico2_atr_result;

typedef struct {
    const pico2_contacts *io;
    const urdos_features *offer; /* what the ATR is built from before the card is known: the board's features */
    urdos_t0 *t0;
    volatile bool due;           /* RST rose, or was high when the contacts were armed, and no ATR answered it */
    bool answered;               /* the ATR of this activation is out and RST stayed high */
    bool holding;                /* NULL procedure bytes are owed (a header held) */
    unsigned atrs;               /* ATRs sent since pico2_link_init */
    /* The time from RST to the last ATR's first character (UD-33; the bench reads it off the display). */
    uint32_t rose_us;            /* RST's edge, or the arm when RST was high then (by_level): the low 32 bits of the us timer */
    bool by_level;
    uint32_t atr_after_us;       /* from rose_us to the ATR's first character */
    uint32_t hz;                 /* the reader's clock, measured before the ATR */
    uint8_t atr[URDOS_ATR_MAX];
    size_t atr_len;
    uint8_t out[PICO2_LINK_OUT_MAX];
    char line[40];
    /*
     * What the board's contact layer offers beside T = 0 in the ATR before its card is there (urdos/atr.h
     * URDOS_ATR_T1; 0 after pico2_link_init), and, after a PPS to T = 1 during the start, how many
     * characters came (kept in t0->apdu, PICO2_T1_PENDING_MAX) and 1 + the index of the first with a wrong
     * parity (0: none), for the session to give the core's T = 1 once the card is set up (contact.c).
     */
    uint8_t interfaces;
    uint16_t t1_pending_len;
    uint16_t t1_pending_parity;
} pico2_link;

void pico2_link_init(pico2_link *link, const pico2_contacts *io, const urdos_features *offer, urdos_t0 *t0);
/* Right after RST's rising edge was enabled: RST already high is a rise the firmware came too late to see. */
void pico2_link_armed(pico2_link *link);
/* RST's rising edge (the interrupt), at `at_us`: the low 32 bits of the microsecond timer, read in the handler. */
void pico2_link_rose(pico2_link *link, uint32_t at_us);
/* A reset is due: RST rose and is high. */
bool pico2_link_due(const pico2_link *link);
/*
 * The ATR for the reset due, cold or warm; the clock measured first, the I/O line looked at. Before the card is known it is
 * built from the board's features (urdos_t0_atr_offer), afterwards (pico2_link_answer_card) it is the card's own
 * (urdos_t0_atr_first): the two differ only where pico2_atr_matches says so (register page UD-33). Two functions, so
 * that nothing the start reaches (pico2_link_poll) can reach the card, in the code as in the stack's call graph.
 */
pico2_atr_result pico2_link_answer(pico2_link *link, bool cold);
pico2_atr_result pico2_link_answer_card(pico2_link *link, urdos_card *card, bool cold);
/*
 * While there is no card (the start): an ATR due answered, a PPS answered, a command header held with NULL
 * procedure bytes, RST falling taken as the activation's end. Cheap when there is nothing to do; the store's
 * reads call it. After a PPS to T = 1, the characters are kept (t1_pending) and nothing is answered: T = 1 has
 * no procedure byte, and the terminal waits BWT for the card's first block (TS 102 221 v18.4 clause 7.2.3.1.4).
 */
void pico2_link_poll(pico2_link *link);
/* The activation is over (RST fell): nothing held, nothing answered. */
void pico2_link_end(pico2_link *link);

/* The steps of the board's start (ports/pico2/main.c). */
typedef struct {
    void *ctx;
    void (*arm)(void *ctx);             /* the contacts: pins, state machines, RST's edge, then pico2_link_armed */
    void (*poll)(void *ctx);            /* pico2_link_poll */
    bool (*mount)(void *ctx);           /* the store and the platform; their reads poll the contacts; false: none */
    void (*card)(void *ctx);            /* the card on what was mounted */
    bool (*vbus)(void *ctx);            /* USB's VBUS present */
    bool (*rst)(void *ctx);             /* RST's level */
    bool (*clock_running)(void *ctx);   /* the reader's clock runs */
    void (*selftest)(void *ctx);        /* the loopback self-test */
    uint64_t (*now_us)(void *ctx);      /* microseconds, never wrapping */
    bool (*atr_sent)(void *ctx);        /* an ATR went out since the contacts were armed */
} pico2_start_ops;

/* The start in the order above; true when the store was mounted. */
bool pico2_start(const pico2_start_ops *ops);

/*
 * The ATR the card would give of itself (urdos_card_atr) against the one the board sends, built from its features and the interfaces
 * its contact layer offers (T = 1) before the store: the same for a card on its platform; not for a board without a store (no eUICC
 * functions), a card whose MF TERMINATE CARD USAGE ended, or one that requires TS 102 484's secure channel (register page UD-33).
 */
bool pico2_atr_matches(const urdos_card *card, const urdos_features *offer, uint8_t interfaces);

#endif
