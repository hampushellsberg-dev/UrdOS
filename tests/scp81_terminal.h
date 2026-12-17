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
 * UrdOS tests: the scripted terminal of the SCP81 tests (tests/scp81_terminal.c), for tests/test_scp81.c and the live probe
 * tests/scp81_probe.c. It answers the card's proactive commands as a terminal of TS 102 223 v18.3 does (the BIP commands
 * of clauses 6.4.27 to 6.4.31, TIMER MANAGEMENT, SET UP EVENT LIST), with the faults a test asks for; behind each channel
 * stands a peer of the test (a RAS, a DNS server) that is handed what the card sends and gives what goes back. Between
 * the card's commands it sends the events (Data available, Channel status) and the expiries of the card's timers, else
 * STATUS.
 */
#ifndef URDOS_TEST_SCP81_TERMINAL_H
#define URDOS_TEST_SCP81_TERMINAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The far end of a channel: what the card sent on it (`udp` the transport), and the octets back into reply; their number. */
typedef size_t scp81_exchange(void *ctx, bool udp, const uint8_t *sent, size_t len, uint8_t *reply, size_t cap);
/* Octets that come later from the far end (a live server): into reply, their number; 0 for none now. */
typedef size_t scp81_later(void *ctx, uint8_t *reply, size_t cap);
/* The channel the card opened with these objects (Data destination address and transport), and its closing. */
typedef bool scp81_opened(void *ctx, bool udp, const uint8_t *address, uint8_t address_len, uint16_t port);
typedef void scp81_closed(void *ctx);

typedef struct {
    scp81_exchange *exchange;
    scp81_later *later;
    scp81_opened *opened;
    scp81_closed *closed;
    void *ctx;
    /* the faults */
    unsigned refuse_opens;   /* the next OPEN CHANNELs answered '3A' (Bearer Independent Protocol error) */
    unsigned drop_after;     /* the link drops after this many SEND DATA on a TCP channel (a Channel status event); 0 never */
    bool silent;             /* the far end answers nothing (the Inactivity Timeout) */
    uint8_t dns_servers;     /* the DNS server addresses in the answer to the request (192.0.2.53, .54) */
    /* what happened */
    unsigned commands;
    unsigned of_type[256];
    unsigned opens;
    unsigned closes;
    unsigned sends;
    unsigned events;
    unsigned expiries;
    unsigned timer_starts[9];
    uint32_t timer_left[9];
    uint32_t timer_value[9];
    uint8_t channel;         /* the open channel (1), 0 for none */
    bool udp;
    uint8_t address[17];
    uint8_t address_len;
    uint16_t port;
    uint8_t open_objects[255];
    uint8_t open_len;
    uint8_t rx[4096];        /* what waits in the terminal's buffer for RECEIVE DATA */
    size_t rx_len;
    bool told;               /* Data available sent for what waits */
    bool dropped;            /* the link dropped: Channel status owed */
    unsigned last_sw;
    unsigned idle;
    /*
     * A UDP channel keeps the datagrams apart (TS 102 223 v18.3 clause 6.4.29): each octet
     * run the far end gives back is one datagram, handed out by RECEIVE DATA one at a time
     * with the Channel data length of what is left of it; SEND DATA "store data in Tx buffer"
     * pieces wait in tx and go with the next "send immediately" as one SDU (clause 6.4.30).
     */
    size_t datagram[32];
    unsigned datagrams;
    uint8_t tx[2048];
    size_t tx_len;
    unsigned stored;         /* SEND DATA pieces stored */
    unsigned sdus;           /* datagrams sent on a UDP channel */
    size_t sdu_max;          /* the longest of them */
    /* The last SEND SHORT MESSAGE (its objects after the device identities, its destination), answered '00'. */
    uint8_t sms[255];
    uint8_t sms_len;
    uint8_t sms_destination;
    /* A151: Channel status and Channel data length one octet longer than defined (TS 102 223 clause 6.10.8). */
    bool longer;
    /* The length the last Data available told, and whether the card's next RECEIVE DATA is still to come. */
    uint8_t announced;
    bool announce_owed;
    /* The first RECEIVE DATA after a Data available: how many, and how many asked other than min(told, 200) (urdos/scp81.h). */
    unsigned asked_checked;
    unsigned asked_off;
} scp81_rig;

extern scp81_rig srig;

/* A fresh terminal, its TERMINAL PROFILE sent (TEST_MAXIMAL_PROFILE). */
void scp81_rig_reset(void);
/* One action: FETCH and answer, else an event, else a timer's expiry, else STATUS. */
void scp81_rig_step(void);
/* Actions until `until` says so or `max` were done; how many. */
unsigned scp81_rig_run(unsigned max, bool (*until)(void));

#endif
