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
 * UrdOS tests: the SCP81 session of the card against a RAS that is not ours (tests/scp81_ras.py: Python's ssl, OpenSSL's
 * TLS 1.2 with the PSK of RFC 4279, Python's HTTP parsing). The card is the tests' card on the reference image with the
 * Administration Session Parameters and the SCP81 key set of PE-SecurityDomain-MNO-SD-5 (TCA test specification v3.4
 * clause 6.14.10.5), its TLS client the PSK stand-in of core/src/scp81_tls.c; the scripted terminal of
 * tests/scp81_terminal.c answers its BIP commands and carries each channel's octets over a TCP connection of the loopback
 * to the RAS's port, whatever address the parameters name (it is written to the output).
 *
 * Usage: urdos-scp81-probe <port> <identity> [<trigger hex>]
 * Prints one line "end=<n> strings=<n> requests=<n> suite=<hex> address=<hex> port=<n>"; exit 0 when the session ended
 * with the RAS's final response.
 */
#include <arpa/inet.h>
#include <errno.h>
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
#include "urdos/toolkit.h"

int urdos_test_failures;
int urdos_test_checks;

#define MNO_SD_5_VALUE                                                                                                        \
    "842535070200000300000239020578470A0947534D4165554943433C03021F413E05217F000001850A0650534B49443102400189778A096C"         \
    "6F63616C686F73748B582F2F73652D69642F6569642F30303633363835363030303030303030303030303030303030303030303737373B2F2F61612D69" \
    "642F6169642F413030303030303031382F34333444303830393041304230433030303030308C102F67736D612F61646D696E6167656E74"
#define MNO_SD_5_PSK "F0C0FAAC0EF1364A3E5EB4229CF797A3752CD0C8277844576B3E05D505A03F21"
#define MNO_SD_5_DEK "11223344556677889910111213141516"

static uint8_t stored[512];
static uint16_t stored_len;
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
        *len = (uint8_t)hex_bytes(MNO_SD_5_PSK, out_, cap);
        return true;
    }
    if (kid == 2u) {
        *type = 0x88u;
        *len = (uint8_t)hex_bytes(MNO_SD_5_DEK, out_, cap);
        return true;
    }
    return false;
}

/* The domain's "i" (Table 3-1): '04' TLS 1.2, or the run's ('08' TLS 1.3, '0C' both). */
static uint8_t probe_i = 0x04u;

static bool p_options(const urdos_card *c, uint8_t domain, uint8_t *i)
{
    (void)c;
    *i = probe_i;
    return domain == 0u;
}

static const urdos_scp81_store probe_store = { p_parameters, p_key, p_options };

/* The real client's suite, noted for the output (the ops otherwise as they are). */
static uint16_t note_suite(const urdos_tls *tls)
{
    uint16_t s = urdos_scp81_tls_psk.suite(tls);

    if (s != 0u) {
        suite_seen = s;
    }
    return s;
}

static urdos_scp81_tls_ops noted;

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
    n = recv(sock, reply, cap, 0);
    if (n <= 0) {
        return 0u;
    }
    return (size_t)n;
}

static size_t live_exchange(void *ctx, bool udp, const uint8_t *sent, size_t len, uint8_t *reply, size_t cap)
{
    (void)ctx;
    if (udp || sock < 0) {
        return 0u;
    }
    if (send(sock, sent, len, 0) != (ssize_t)len) {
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
    if (udp) {
        return false;
    }
    seen_address_len = address_len;
    memcpy(seen_address, address, address_len);
    seen_port = port;
    sock = socket(AF_INET, SOCK_STREAM, 0);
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
    char value[1024];
    unsigned i;

    if (argc == 2 && strcmp(argv[1], "aid") == 0) {
        /* The AID of the reference image's RFM instance of the MF, as clause 3.4.2 writes it, for the RAS's program. */
        urdos_rfm rfm;
        char text[48];
        size_t n;

        fresh_with(TEST_IMAGE_RFM);
        if (!urdos_rfm_read(card.fs, 0u, &rfm) || (n = urdos_scp81_aid_text(rfm.aid, rfm.aid_len, text, sizeof(text) - 1u)) == 0u) {
            return 1;
        }
        text[n] = '\0';
        printf("%s\n", text);
        return 0;
    }
    if (argc < 3) {
        fprintf(stderr, "usage: urdos-scp81-probe <port> <identity> [<trigger hex> [<i hex>]] | aid\n");
        return 2;
    }
    ras_port = (uint16_t)atoi(argv[1]);
    fresh_with(TEST_IMAGE_RFM);
    /* MNO-SD-5's parameters with the PSK Identity of the run (the RAS refuses another). */
    {
        size_t id_len = strlen(argv[2]);
        char sec[160];
        char id_hex[130];

        for (i = 0u; i < id_len && i < 64u; i++) {
            (void)snprintf(&id_hex[2u * i], 3u, "%02X", (unsigned char)argv[2][i]);
        }
        id_hex[2u * (id_len < 64u ? id_len : 64u)] = '\0';
        (void)snprintf(sec, sizeof(sec), "85%02X%02X%s024001", (unsigned)(id_len + 4u), (unsigned)id_len, id_hex);
        (void)snprintf(value, sizeof(value), "%.78s%s%s", MNO_SD_5_VALUE, sec, &MNO_SD_5_VALUE[78 + 24]);
    }
    stored_len = (uint16_t)hex_bytes(value, stored, sizeof(stored));
    trigger_len = hex_bytes((argc > 3) ? argv[3] : "8100", trigger, sizeof(trigger));
    if (argc > 4) {
        probe_i = (uint8_t)strtoul(argv[4], NULL, 16);
    }
    urdos_scp81_stored = &probe_store;
    noted = urdos_scp81_tls_psk;
    noted.suite = note_suite;
    urdos_scp81_tls = &noted;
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
    printf(" port=%u checks_failed=%d\n", seen_port, urdos_test_failures);
    live_closed(NULL);
    return (idle() && card.scp81.ended == URDOS_SCP81_END_DONE) ? 0 : 1;
}
