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
 * UrdOS: the BIP echo, a test application of the host port.
 *
 * When the terminal reports normal service, the echo opens a TCP channel to a loopback address that is a
 * literal of the build, sends 64 bytes over it, reads what comes back, compares and closes the channel,
 * once per card session. It is in urdos-host only when built with the meson option bip_echo, and in the
 * test program; never in the board build. Its state is the host port's: one card in the process.
 */
#ifndef URDOS_HOST_ECHO_H
#define URDOS_HOST_ECHO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "urdos/toolkit.h"

/* The owner of the echo's commands. */
#define URDOS_ECHO_ID 0xECu
/* The far end: 127.0.0.10, TCP port 7777 (clear of 127.0.0.1 to .4, which a local eIM's test setup may take). */
#define URDOS_ECHO_ADDRESS_0 127u
#define URDOS_ECHO_ADDRESS_1 0u
#define URDOS_ECHO_ADDRESS_2 0u
#define URDOS_ECHO_ADDRESS_3 10u
#define URDOS_ECHO_PORT 7777u
#define URDOS_ECHO_BUFFER 1000u
#define URDOS_ECHO_LEN 64u
/* RECEIVE DATA commands in one echo at most. */
#define URDOS_ECHO_READS 8u

typedef enum {
    URDOS_ECHO_WAITING = 0, /* for normal service */
    URDOS_ECHO_OPENING,     /* OPEN CHANNEL */
    URDOS_ECHO_STATUS,      /* GET CHANNEL STATUS */
    URDOS_ECHO_SENDING,     /* SEND DATA */
    URDOS_ECHO_AWAITING,    /* for Data available */
    URDOS_ECHO_RECEIVING,   /* RECEIVE DATA */
    URDOS_ECHO_CLOSING,     /* CLOSE CHANNEL */
    URDOS_ECHO_DONE
} urdos_echo_step;

typedef enum {
    URDOS_ECHO_NONE = 0,  /* no verdict yet */
    URDOS_ECHO_EQUAL,     /* all 64 back and equal */
    URDOS_ECHO_DIFFERENT, /* a byte that differs */
    URDOS_ECHO_LONG,      /* more than 64 back */
    URDOS_ECHO_SHORT,     /* URDOS_ECHO_READS reads and not all of it */
    URDOS_ECHO_DROPPED,   /* the terminal reported the link dropped */
    URDOS_ECHO_NO_LINK,   /* a channel without its link, or a buffer under 64 */
    URDOS_ECHO_ENDED,     /* a step's command ended without being performed */
    URDOS_ECHO_CANNOT     /* the terminal does not offer what a step needs */
} urdos_echo_verdict;

typedef struct {
    uint8_t step;      /* urdos_echo_step */
    bool issued;       /* the step's command is out */
    uint8_t verdict;   /* urdos_echo_verdict */
    uint8_t failed_at; /* the step the verdict came at, for any but URDOS_ECHO_EQUAL */
    uint8_t kind;      /* that command's outcome: urdos_outcome_kind */
    uint8_t general;   /* its general result, and the first byte of its additional information ('00' for none) */
    uint8_t additional;
    uint8_t channel;   /* the channel the terminal assigned */
    uint16_t received;
    uint8_t reads;
    uint8_t left;      /* what the terminal said waits in its buffer ('FF': "more than 255", TS 102 223 v18.3 clause 8.54) */
} urdos_echo_state;

extern const urdos_toolkit_application urdos_echo_application;
/* The application list of a build with the echo. */
extern const urdos_toolkit_application *const urdos_echo_applications[];

/* A new card session: the echo starts over. */
void urdos_echo_reset(void);
const urdos_echo_state *urdos_echo_now(void);
/* One line for the state: the verdict, or the step the echo waits at. */
size_t urdos_echo_describe(char *out, size_t cap);

#endif
