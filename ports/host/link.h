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
 * UrdOS on the workstation: the two ends of the link of docs/usb-link.md on a terminal device.
 * The host end (--link) asks a card on a board for what a reader asks of a card; the card end
 * (--serve-link) plays the board, on a pseudo terminal, for the tests.
 */
#ifndef URDOS_HOST_LINK_H
#define URDOS_HOST_LINK_H

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/atr.h"
#include "urdos/card.h"
#include "urdos/link.h"

/* How long the host waits for each answer, in milliseconds. */
#define HOST_LINK_HELLO_MS 1000
#define HOST_LINK_POWER_MS 2000
#define HOST_LINK_APDU_MS 5000
/* The self-test (UX-92): every known answer on the board's CPU, a few seconds at most there. */
#define HOST_LINK_SELF_TEST_MS 30000

typedef struct {
    const char *path;
    int fd;
    uint8_t sequence;
    urdos_link_rx rx;
    /* The ATR of HELLO, then of the last power on or reset. */
    uint8_t atr[URDOS_ATR_MAX];
    size_t atr_len;
    /* What the board said it is, after the version. */
    char name[64];
} host_link;

/* Open the device and greet the card. 0 when a card of this link version answered; -1 otherwise, the device closed. */
int host_link_open(host_link *link, const char *path);
void host_link_close(host_link *link);

/*
 * One request and its answer, ERROR included. 0 with the answer; -1 when the link is lost: the
 * device went away or no answer with the request's sequence number came in time. The link is
 * closed then, and nothing is made up for the card.
 */
int host_link_exchange(host_link *link, uint8_t type, const uint8_t *payload, size_t len, urdos_link_frame *answer, int timeout_ms);

/*
 * The card end: a pseudo terminal whose other side is named on standard output, and also at `alias`
 * (a symbolic link) when given; requests are answered by `card` until `stop` is set or the terminal
 * fails. Returns 0 when stopped, -1 on a failure, HOST_LINK_TERMINATED when the card is TERMINATED:
 * the workstation's model of the Pico 2, which then names no terminal at its start and answers
 * nothing after the answer of the command that terminated it, and says on stderr why it stopped.
 */
#define HOST_LINK_TERMINATED (-2)
int host_link_serve(urdos_card *card, const char *alias, volatile sig_atomic_t *stop);

#endif
