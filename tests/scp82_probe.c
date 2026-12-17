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
 * UrdOS tests: the SCP82 session of the card (GP Amendment M v1.0) against a RAS that is not ours (tests/scp82_ras.py: a
 * DTLS 1.2 server with the PSK key exchange of RFC 4279 written on Python's cryptography and hmac, and a CoAP codec of its
 * own; or OpenSSL's s_server for the handshake alone). The card is the tests' card on the reference image with the
 * Administration Session Parameters and the SCP82 key set of PE-SecurityDomain-MNO-SD-12 (TCA test specification v3.4
 * clause 6.14.10.12), its DTLS client the card's own (core/src/scp82_session.c, urdos_tls_begin_psk); the scripted
 * terminal of tests/scp81_terminal.c answers its BIP commands and carries each datagram of the UDP channel over a UDP
 * socket of the loopback to the RAS's port, whatever address the parameters name (it is written to the output).
 *
 * Usage: urdos-scp82-probe <port> [<trigger hex> [<psk hex>]] | aid
 * Prints one line "end=<n> strings=<n> requests=<n> suite=<hex> address=<hex> port=<n> sdus=<n> sdu_max=<n>"; exit 0 when
 * the session ended with the RAS's final response.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "check.h"
#include "internal.h"
#include "scp81_terminal.h"
#include "support.h"
#include "urdos/rfm.h"
#include "urdos/scp81.h"
#include "urdos/scp82.h"
#include "urdos/toolkit.h"

int urdos_test_failures;
int urdos_test_checks;

/* TCA test specification v3.4 clause 6.14.10.12: the '85' value of PE-SecurityDomain-MNO-SD-12, its PSK and DEK. */
#define MNO_SD_12_VALUE                                                                                                        \
    "842535070200000300000239020578470A0947534D4165554943433C03011F413E05217F000001850A0650534B494431024001897E8A096C"         \
    "6F63616C686F73748B582F2F73652D69642F6569642F30303633363835363030303030303030303030303030303030303030303737373B2F2F61612D69" \
    "642F6169642F413030303030303031382F3433344430383039304130423043303030303030AC178C0372616D8C0561646D696E8D09636D643D6669727374"
#define MNO_SD_12_PSK "F0C0FAAC0EF1364A3E5EB4229CF797A3752CD0C8277844576B3E05D505A03F21"
#define MNO_SD_12_DEK "11223344556677889910111213141516"

static uint8_t stored[512];
static uint16_t stored_len;
static const char *psk_hex = MNO_SD_12_PSK;
static int sock = -1;
static uint16_t ras_port;
static uint8_t seen_address[17];
static uint8_t seen_address_len;
static uint16_t seen_port;
static uint16_t suite_seen;

static bool p_parameters(const urdos_card *c, uint8_t domain, uint8_t tag, uint8_t *out_, uint16_t cap, uint16_t *len)
{
    (void)c;
    if (domain != 0u || tag != 0x85u || stored_len > cap) {
        return false;
    }
    memcpy(out_, stored, stored_len);
    *len = stored_len;
    return true;
}

static bool p_key(const urdos_card *c, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t *type, uint8_t *out_, uint8_t cap, uint8_t *len)
{
    (void)c;
    if (domain != 0u || kvn != 0x40u || cap < 32u) {
        return false;
    }
    if (kid == 1u) {
        *type = 0x85u;
        *len = (uint8_t)hex_bytes(psk_hex, out_, cap);
        return true;
    }
    if (kid == 2u) {
        *type = 0x88u;
        *len = (uint8_t)hex_bytes(MNO_SD_12_DEK, out_, cap);
        return true;
    }
    return false;
}

/* MNO-SD-12: '81 02 80 00' and '81 02 82 04', no SCP81. */
static bool p_options(const urdos_card *c, uint8_t domain, uint8_t *i)
{
    (void)c;
    (void)domain;
    *i = 0u;
    return false;
}

static bool p_options82(const urdos_card *c, uint8_t domain, uint8_t *i)
{
    (void)c;
    *i = 0x04u;
    return domain == 0u;
}

static const urdos_scp81_store probe_store = { p_parameters, p_key, p_options };
static const urdos_scp82_store probe_store82 = { p_options82 };

static uint16_t note_suite(const urdos_tls *tls)
{
    uint16_t s = urdos_scp82_dtls_psk.base.suite(tls);

    if (s != 0u) {
        suite_seen = s;
    }
    return s;
}

static urdos_scp82_tls_ops noted;

static size_t wait_read(uint8_t *reply, size_t cap, int timeout_ms)
{
    struct pollfd p;
    ssize_t n;

    if (sock < 0 || cap == 0u) {
        return 0u;
    }
    p.fd = sock;
    p.events = POLLIN;
    p.revents = 0;
    if (poll(&p, 1, timeout_ms) <= 0) {
        return 0u;
    }
    /* One datagram (a UDP socket's recv never joins two). */
    n = recv(sock, reply, cap, 0);
    return (n <= 0) ? 0u : (size_t)n;
}

static size_t live_exchange(void *ctx, bool udp, const uint8_t *sent, size_t len, uint8_t *reply, size_t cap)
{
    (void)ctx;
    if (!udp || sock < 0 || send(sock, sent, len, 0) != (ssize_t)len) {
        return 0u;
    }
    return wait_read(reply, cap, 200);
}

static size_t live_later(void *ctx, uint8_t *reply, size_t cap)
{
    (void)ctx;
    return wait_read(reply, cap, 100);
}

static bool live_opened(void *ctx, bool udp, const uint8_t *address, uint8_t address_len, uint16_t port)
{
    struct sockaddr_in a;

    (void)ctx;
    if (!udp) {
        return false;
    }
    seen_address_len = address_len;
    memcpy(seen_address, address, address_len);
    seen_port = port;
    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        return false;
    }
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(ras_port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(sock, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(sock);
        sock = -1;
        return false;
    }
    return true;
}

static void live_closed(void *ctx)
{
    (void)ctx;
    if (sock >= 0) {
        close(sock);
        sock = -1;
    }
}

static const urdos_toolkit_application *const with_scp81[] = { &urdos_scp81_application, NULL };

static bool idle(void)
{
    return card.scp81.step == URDOS_SCP81_IDLE && card.proactive.state == URDOS_PROACTIVE_IDLE && !card.scp81.queued;
}

int main(int argc, char **argv)
{
    uint8_t trigger[255];
    size_t trigger_len;
    unsigned i;

    if (argc == 2 && strcmp(argv[1], "aid") == 0) {
        /* The AID of the reference image's RFM instance of the MF, for the RAS's '81'. */
        urdos_rfm rfm;

        fresh_with(TEST_IMAGE_RFM);
        if (!urdos_rfm_read(card.fs, 0u, &rfm)) {
            return 1;
        }
        for (i = 0u; i < rfm.aid_len; i++) {
            printf("%02X", rfm.aid[i]);
        }
        printf("\n");
        return 0;
    }
    if (argc < 2) {
        fprintf(stderr, "usage: urdos-scp82-probe <port> [<trigger hex> [<psk hex>]] | aid\n");
        return 2;
    }
    ras_port = (uint16_t)atoi(argv[1]);
    fresh_with(TEST_IMAGE_RFM);
    stored_len = (uint16_t)hex_bytes(MNO_SD_12_VALUE, stored, sizeof(stored));
    trigger_len = hex_bytes((argc > 2) ? argv[2] : "8100", trigger, sizeof(trigger));
    if (argc > 3) {
        psk_hex = argv[3];
    }
    urdos_scp81_stored = &probe_store;
    urdos_scp82_stored = &probe_store82;
    noted = urdos_scp82_dtls_psk;
    noted.base.suite = note_suite;
    urdos_scp82_tls = &noted;
    urdos_toolkit_applications = with_scp81;
    memset(&srig, 0, sizeof(srig));
    srig.exchange = live_exchange;
    srig.later = live_later;
    srig.opened = live_opened;
    srig.closed = live_closed;
    scp81_rig_reset();
    if (urdos_scp81_trigger(&card, 0u, trigger, (uint16_t)trigger_len) != URDOS_SCP81_TAKEN) {
        printf("end=refused\n");
        return 1;
    }
    (void)scp81_rig_run(20000u, idle);
    printf("end=%u strings=%u requests=%u suite=%04X address=", card.scp81.ended, card.scp81.strings, card.scp81.requests, suite_seen);
    for (i = 0u; i < seen_address_len; i++) {
        printf("%02X", seen_address[i]);
    }
    printf(" port=%u sdus=%u sdu_max=%zu checks_failed=%d\n", seen_port, srig.sdus, srig.sdu_max, urdos_test_failures);
    live_closed(NULL);
    return (idle() && card.scp81.ended == URDOS_SCP81_END_DONE) ? 0 : 1;
}
