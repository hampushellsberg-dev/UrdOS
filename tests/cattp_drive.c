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
 * UrdOS test program: the card's CAT_TP engine (core/src/cattp.c) driven line by line, for the peer of
 * tests/cattp_peer.py, which holds it to the state tables of ETSI TS 102 127 V15.0.0 clause 5.4.
 *
 * A line is a request; the answer is the request's return, every PDU the engine sent, the peer's identification data
 * the record keeps, its signals, state and variables, then a line with a single dot:
 *   init <pdu_max> <sdu_max> <retries> <retransmit> <close_wait>
 *   passive <local> <remote> <iss>          active <local> <remote> <allocate> <iss> <identification hex or ->
 *   arrive <pdu hex>    send <sdu hex>    nul    recv    close    tick <n>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "urdos/cattp.h"

#define LINE_MAX 4200u

static urdos_cattp_conn conn;

static size_t unhex(const char *text, uint8_t *out, size_t cap)
{
    size_t n = 0u;

    if (strcmp(text, "-") == 0) {
        return 0u;
    }
    while (text[0] != '\0' && text[1] != '\0' && n < cap) {
        unsigned value;

        if (sscanf(text, "%2x", &value) != 1) {
            break;
        }
        out[n++] = (uint8_t)value;
        text += 2;
    }
    return n;
}

static void print_hex(const char *label, const uint8_t *octets, uint16_t len)
{
    uint16_t i;

    printf("%s ", label);
    for (i = 0u; i < len; i++) {
        printf("%02X", octets[i]);
    }
    printf("\n");
}

static void report(int ret)
{
    uint8_t pdu[URDOS_CATTP_PDU_MAX];
    uint16_t len;

    if (ret >= 0) {
        printf("ret %d\n", ret);
    }
    while (urdos_cattp_take(&conn, pdu, sizeof(pdu), &len)) {
        print_hex("out", pdu, len);
    }
    {
        uint8_t ident_len = 0u;
        const uint8_t *ident = urdos_cattp_peer_identification(&conn, &ident_len);

        print_hex("ident", ident, ident_len);
    }
    printf("sig %u\nstate %u\n", (unsigned)urdos_cattp_signals(&conn), (unsigned)conn.state);
    printf("vars %u %u %u %u %u %u %u %u %u %u\n", (unsigned)conn.snd_ini_seq_nb, (unsigned)conn.snd_nxt_seq_nb,
           (unsigned)conn.snd_una_pdu_seq_nb, (unsigned)conn.snd_win_size, (unsigned)conn.rcv_ini_seq_nb,
           (unsigned)conn.rcv_cur_seq_nb, (unsigned)conn.rcv_win_size, (unsigned)conn.local_port, (unsigned)conn.remote_port,
           (unsigned)conn.outbox_dropped);
    printf(".\n");
    fflush(stdout);
}

int main(void)
{
    static char line[LINE_MAX];
    static uint8_t octets[LINE_MAX / 2u];

    while (fgets(line, sizeof(line), stdin) != NULL) {
        char word[16] = { 0 };
        char arg[LINE_MAX] = { 0 };
        unsigned a = 0u, b = 0u, c = 0u, d = 0u, e = 0u;

        line[strcspn(line, "\r\n")] = '\0';
        if (sscanf(line, "%15s", word) != 1) {
            continue;
        }
        if (strcmp(word, "init") == 0 && sscanf(line, "%*s %u %u %u %u %u", &a, &b, &c, &d, &e) == 5) {
            urdos_cattp_config config = { (uint16_t)a, (uint16_t)b, (uint8_t)c, (uint16_t)d, (uint16_t)e };

            report(urdos_cattp_init(&conn, &config) ? 0 : 1);
        } else if (strcmp(word, "passive") == 0 && sscanf(line, "%*s %u %u %u", &a, &b, &c) == 3) {
            report((int)urdos_cattp_open_passive(&conn, (uint16_t)a, (uint16_t)b, (uint16_t)c));
        } else if (strcmp(word, "active") == 0 && sscanf(line, "%*s %u %u %u %u %4199s", &a, &b, &c, &d, arg) == 5) {
            size_t n = unhex(arg, octets, sizeof(octets));

            report((int)urdos_cattp_open_active(&conn, (uint16_t)a, (uint16_t)b, (uint16_t)c, (uint16_t)d, octets, (uint8_t)n));
        } else if (strcmp(word, "arrive") == 0 && sscanf(line, "%*s %4199s", arg) == 1) {
            size_t n = unhex(arg, octets, sizeof(octets));

            urdos_cattp_arrival(&conn, octets, (uint16_t)n);
            report(-1);
        } else if (strcmp(word, "send") == 0 && sscanf(line, "%*s %4199s", arg) == 1) {
            size_t n = unhex(arg, octets, sizeof(octets));

            report((int)urdos_cattp_send(&conn, octets, (uint16_t)n));
        } else if (strcmp(word, "nul") == 0) {
            report((int)urdos_cattp_send_nul(&conn));
        } else if (strcmp(word, "recv") == 0) {
            uint16_t len = 0u;
            int ret = (int)urdos_cattp_receive(&conn, octets, (uint16_t)sizeof(octets), &len);

            print_hex("data", octets, len);
            report(ret);
        } else if (strcmp(word, "close") == 0) {
            report((int)urdos_cattp_close(&conn));
        } else if (strcmp(word, "tick") == 0 && sscanf(line, "%*s %u", &a) == 1) {
            urdos_cattp_tick(&conn, (uint16_t)a);
            report(-1);
        } else {
            printf("error %s\n.\n", word);
            fflush(stdout);
        }
    }
    return 0;
}
