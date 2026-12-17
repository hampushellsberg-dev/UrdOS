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
 * UrdOS tests: the SCWS's local server, HTTP on 3516 and HTTPS on 4116 (OMA SCWS V1.2.1 clause 8.1), for clients that
 * are not ours (tests/scws_https_client.py: Python's http.client over Python's ssl, OpenSSL at TLS 1.0, 1.1 and 1.2).
 * The tests' card on the reference image with the SCWS application; this program is its terminal in UICC Server Mode
 * (TS 102 223 v18.3 clauses 6.4.27.5, 6.4.28 to 6.4.30, 7.5.10 and 7.5.11): each OPEN CHANNEL in UICC Server Mode is
 * bound to a TCP socket of the loopback that listens for the port the card asked, a client's octets go to the card by
 * Data available and RECEIVE DATA, what the card sends goes to the client, a CLOSE CHANNEL back to LISTEN ends the
 * connection, and a client that goes is told to the card by a Channel status of "TCP in LISTEN state".
 *
 * Usage: urdos-scws-https-probe <credential file> <psk identity> <psk key hex>
 *   the credential file: one line, hex fields: the certificate (DER), p, q, q^-1 mod p, d mod (p - 1), d mod (q - 1), each
 *   key part of half the modulus; "-" for none (then only the PSK suites).
 * Prints "ports <http> <https> <page length>" once the card listens, then answers lines on stdin: "stats" prints
 * "requests=<n> https=<n> resumed=<n> busy=<n> step=<n> checks_failed=<n>"; "quit" or the end of stdin ends it.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/cat.h"
#include "urdos/scws.h"
#include "urdos/toolkit.h"

int urdos_test_failures;
int urdos_test_checks;

/* ---- the credential and the PSK of the run ---- */

static urdos_scws_credential loaded;
static bool have_loaded;
static uint8_t psk_identity[64];
static size_t psk_identity_len;
static uint8_t psk_key[URDOS_TLS11_PSK_MAX];
static size_t psk_key_len;

static bool probe_read(struct urdos_card *c, uint8_t slot, urdos_scws_credential *out_)
{
    (void)c;
    (void)slot;
    if (!have_loaded) {
        return false;
    }
    *out_ = loaded;
    return true;
}

static bool probe_psk(struct urdos_card *c, uint8_t slot, const uint8_t *identity, uint16_t identity_len, uint8_t *key, uint8_t *key_len)
{
    (void)c;
    (void)slot;
    if (psk_identity_len == 0u || identity_len != psk_identity_len || memcmp(identity, psk_identity, identity_len) != 0) {
        return false;
    }
    memcpy(key, psk_key, psk_key_len);
    *key_len = (uint8_t)psk_key_len;
    return true;
}

static const urdos_scws_credentials probe_source = { probe_read, probe_psk };

static bool load_credential(const char *path)
{
    static char line[8192];
    char *field[6];
    unsigned n = 0u;
    char *p;
    FILE *f;
    size_t half;

    if (strcmp(path, "-") == 0) {
        return true;
    }
    f = fopen(path, "r");
    if (f == NULL || fgets(line, sizeof(line), f) == NULL) {
        if (f != NULL) {
            fclose(f);
        }
        return false;
    }
    fclose(f);
    /* The fields split at spaces (strtok_r is not C11). */
    for (p = line; *p != '\0' && n < 6u;) {
        while (*p == ' ' || *p == '\n') {
            *p++ = '\0';
        }
        if (*p == '\0') {
            break;
        }
        field[n++] = p;
        while (*p != '\0' && *p != ' ' && *p != '\n') {
            p++;
        }
    }
    if (n != 6u) {
        return false;
    }
    loaded.certificate_len = (uint16_t)hex_bytes(field[0], loaded.certificate, sizeof(loaded.certificate));
    half = hex_bytes(field[1], loaded.p, sizeof(loaded.p));
    if (loaded.certificate_len == 0u || half == 0u || hex_bytes(field[2], loaded.q, sizeof(loaded.q)) != half ||
        hex_bytes(field[3], loaded.pq, sizeof(loaded.pq)) != half || hex_bytes(field[4], loaded.dp, sizeof(loaded.dp)) != half ||
        hex_bytes(field[5], loaded.dq, sizeof(loaded.dq)) != half) {
        return false;
    }
    loaded.half = (uint16_t)half;
    have_loaded = true;
    return true;
}

/* ---- the card's content: the configuration and the pages, by the issuer's agent (clause 14.1) ---- */

static unsigned admin_serve(const char *head, const uint8_t *body, size_t body_len)
{
    urdos_scws s;
    urdos_scws_store store;
    static uint8_t request[6000];
    static uint8_t answer[512];
    urdos_scws_request rq;
    size_t h = strlen(head);
    unsigned status = 0u;

    if (h + body_len > sizeof(request)) {
        return 0u;
    }
    memcpy(request, head, h);
    memcpy(&request[h], body, body_len);
    test_work_begins();
    if (urdos_scws_card(&card, &s, &store) && urdos_scws_read_request(request, h + body_len, &rq) == URDOS_SCWS_READ_OK) {
        urdos_scws_call call = { URDOS_SCWS_VIA_ADMIN, URDOS_SCWS_ISSUER, false, &rq, &request[h], body_len };
        urdos_scws_response rsp = { answer, sizeof(answer), 0u, false, false, 0u, 0u };

        status = urdos_scws_serve(&s, &call, &rsp).status;
    }
    test_work_ends();
    return status;
}

static unsigned admin_command(const char *params)
{
    char head[256];

    (void)snprintf(head, sizeof(head),
                   "POST /SCWS/admin HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %u\r\n\r\n",
                   (unsigned)strlen(params));
    return admin_serve(head, (const uint8_t *)params, strlen(params));
}

/* A page of `len` octets, octet i = 'a' + i mod 26 (the client builds the same). */
static unsigned put_page(const char *path, size_t len)
{
    char head[256];
    static uint8_t body[5000];
    size_t i;

    for (i = 0u; i < len && i < sizeof(body); i++) {
        body[i] = (uint8_t)('a' + (i % 26u));
    }
    (void)snprintf(head, sizeof(head), "PUT %s HTTP/1.1\r\nHost: x\r\nContent-Type: text/html\r\nContent-Length: %u\r\n\r\n", path,
                   (unsigned)len);
    return admin_serve(head, body, len);
}

/* ---- the terminal ---- */

typedef struct {
    bool open;
    int listen_fd;
    int fd;
    uint8_t rx[16384];
    size_t rx_len;
    bool told;
    bool gone;
} channel;

static channel channels[8];
static int listen_fds[2] = { -1, -1 };
static uint16_t listen_ports[2];
static unsigned sw;
static size_t page_len;

static int listener(uint16_t *port)
{
    struct sockaddr_in a;
    socklen_t al = sizeof(a);
    int one = 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0) {
        return -1;
    }
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 4) != 0 || getsockname(fd, (struct sockaddr *)&a, &al) != 0) {
        close(fd);
        return -1;
    }
    *port = ntohs(a.sin_port);
    return fd;
}

static unsigned send_apdu(const uint8_t *apdu, size_t len)
{
    return run(apdu, len);
}

/* A TERMINAL RESPONSE to the card's current command: these objects after the command details and device identities. */
static unsigned answer(const uint8_t *objects, size_t len)
{
    static uint8_t apdu[300];
    size_t n = 0u;

    if (len + 14u > sizeof(apdu)) {
        return 0u;
    }
    apdu[n++] = 0x80u;
    apdu[n++] = 0x14u;
    apdu[n++] = 0x00u;
    apdu[n++] = 0x00u;
    apdu[n++] = (uint8_t)(len + 9u);
    apdu[n++] = 0x81u;
    apdu[n++] = 0x03u;
    apdu[n++] = card.proactive.number;
    apdu[n++] = card.proactive.type;
    apdu[n++] = card.proactive.qualifier;
    apdu[n++] = 0x02u;
    apdu[n++] = 0x02u;
    apdu[n++] = 0x82u;
    apdu[n++] = 0x81u;
    memcpy(&apdu[n], objects, len);
    return send_apdu(apdu, n + len);
}

/* An ENVELOPE (Event download) of one event for a channel: '09' Data available or '0A' Channel status. */
static unsigned event(uint8_t which, uint8_t channel_status, int data_length)
{
    uint8_t apdu[32];
    size_t n = 0u;
    size_t body;

    apdu[n++] = 0x80u;
    apdu[n++] = 0xC2u;
    apdu[n++] = 0x00u;
    apdu[n++] = 0x00u;
    apdu[n++] = 0u;
    apdu[n++] = 0xD6u;
    apdu[n++] = 0u;
    apdu[n++] = 0x99u;
    apdu[n++] = 0x01u;
    apdu[n++] = which;
    apdu[n++] = 0x82u;
    apdu[n++] = 0x02u;
    apdu[n++] = 0x82u;
    apdu[n++] = 0x81u;
    apdu[n++] = 0x38u;
    apdu[n++] = 0x02u;
    apdu[n++] = channel_status;
    apdu[n++] = 0x00u;
    if (data_length >= 0) {
        apdu[n++] = 0x37u;
        apdu[n++] = 0x01u;
        apdu[n++] = (uint8_t)data_length;
    }
    body = n - 7u;
    apdu[6] = (uint8_t)body;
    apdu[4] = (uint8_t)(body + 2u);
    return send_apdu(apdu, n);
}

static uint8_t channel_of_command(void)
{
    const uint8_t *v = NULL;
    uint16_t vl = 0u;
    uint16_t at = (card.proactive.len > 1u && card.proactive.command[1] == 0x81u) ? 3u : 2u;

    if (urdos_cat_object(&card.proactive.command[at], (uint16_t)(card.proactive.len - at), 0x02u, &v, &vl) && vl == 2u &&
        v[1] >= 0x21u && v[1] <= 0x27u) {
        return (uint8_t)(v[1] - 0x20u);
    }
    return 0u;
}

static bool object_of_command(uint8_t tag, const uint8_t **v, uint16_t *vl)
{
    uint16_t at = (card.proactive.len > 1u && card.proactive.command[1] == 0x81u) ? 3u : 2u;

    return urdos_cat_object(&card.proactive.command[at], (uint16_t)(card.proactive.len - at), tag, v, vl);
}

static void drop_connection(channel *c)
{
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    c->rx_len = 0u;
    c->told = false;
    c->gone = false;
}

/* The card's current proactive command answered. */
static void serve_command(void)
{
    uint8_t objects[300];
    size_t n = 0u;
    const uint8_t *v = NULL;
    uint16_t vl = 0u;
    uint8_t id = channel_of_command();
    channel *c = (id != 0u) ? &channels[id] : NULL;

    switch (card.proactive.type) {
    case URDOS_CAT_OPEN_CHANNEL: {
        uint16_t port = 0u;
        int which = -1;
        uint8_t i;

        if (object_of_command(0x3Cu, &v, &vl) && vl == 3u) {
            port = (uint16_t)((v[1] << 8) | v[2]);
        }
        which = (port == URDOS_SCWS_PORT_HTTP) ? 0 : (port == URDOS_SCWS_PORT_HTTPS) ? 1 : -1;
        for (i = 1u; i < 8u && channels[i].open; i++) {
        }
        if (which < 0 || i >= 8u) {
            static const uint8_t refused[] = { 0x83u, 0x02u, 0x3Au, 0x00u };

            sw = answer(refused, sizeof(refused));
            return;
        }
        memset(&channels[i], 0, sizeof(channels[i]));
        channels[i].open = true;
        channels[i].fd = -1;
        channels[i].listen_fd = listen_fds[which];
        {
            const uint8_t ok[] = { 0x83u, 0x01u, 0x00u, 0x38u, 0x02u, (uint8_t)(0x40u | i), 0x00u, 0x39u, 0x02u, 0x05u, 0x78u };

            sw = answer(ok, sizeof(ok));
        }
        return;
    }
    case URDOS_CAT_RECEIVE_DATA: {
        size_t want = 0u;
        size_t give;
        size_t left;

        if (c == NULL || !object_of_command(0x37u, &v, &vl) || vl != 1u) {
            static const uint8_t refused[] = { 0x83u, 0x02u, 0x3Au, 0x03u };

            sw = answer(refused, sizeof(refused));
            return;
        }
        want = v[0];
        give = (want < c->rx_len) ? want : c->rx_len;
        left = c->rx_len - give;
        objects[n++] = 0x83u;
        objects[n++] = 0x01u;
        objects[n++] = 0x00u;
        objects[n++] = 0x36u;
        if (give > 0x7Fu) {
            objects[n++] = 0x81u;
        }
        objects[n++] = (uint8_t)give;
        memcpy(&objects[n], c->rx, give);
        n += give;
        objects[n++] = 0x37u;
        objects[n++] = 0x01u;
        objects[n++] = (uint8_t)((left > 255u) ? 255u : left);
        memmove(c->rx, &c->rx[give], left);
        c->rx_len = left;
        if (left == 0u) {
            c->told = false;
        }
        sw = answer(objects, n);
        return;
    }
    case URDOS_CAT_SEND_DATA: {
        static const uint8_t ok[] = { 0x83u, 0x01u, 0x00u, 0x37u, 0x01u, 0xFFu };
        static const uint8_t closed[] = { 0x83u, 0x02u, 0x3Au, 0x03u };

        if (c == NULL || c->fd < 0 || !object_of_command(0x36u, &v, &vl)) {
            sw = answer(closed, sizeof(closed));
            return;
        }
        {
            size_t at = 0u;
            unsigned guard;

            for (guard = 0u; at < vl && guard < 1000u; guard++) {
                ssize_t w = send(c->fd, &v[at], vl - at, MSG_NOSIGNAL);

                if (w > 0) {
                    at += (size_t)w;
                } else if (w < 0 && errno != EAGAIN && errno != EINTR) {
                    break;
                } else {
                    struct pollfd p = { c->fd, POLLOUT, 0 };

                    (void)poll(&p, 1, 50);
                }
            }
            if (at < vl) {
                sw = answer(closed, sizeof(closed));
                return;
            }
        }
        sw = answer(ok, sizeof(ok));
        return;
    }
    case URDOS_CAT_CLOSE_CHANNEL: {
        static const uint8_t ok[] = { 0x83u, 0x01u, 0x00u };

        if (c != NULL) {
            drop_connection(c);
            /* TS 102 223 v18.3 clause 6.4.28: qualifier bit 1 set, back to the listening state; else the channel is closed. */
            if ((card.proactive.qualifier & 0x01u) == 0u) {
                c->open = false;
            }
        }
        sw = answer(ok, sizeof(ok));
        return;
    }
    default: {
        static const uint8_t ok[] = { 0x83u, 0x01u, 0x00u };

        sw = answer(ok, sizeof(ok));
        return;
    }
    }
}

/* Between the card's commands: connections taken, octets read, and the events owed; true when one was sent. */
static bool terminal_turn(void)
{
    uint8_t i;

    for (i = 1u; i < 8u; i++) {
        channel *c = &channels[i];

        if (!c->open) {
            continue;
        }
        if (c->fd < 0) {
            struct pollfd p = { c->listen_fd, POLLIN, 0 };

            if (poll(&p, 1, 0) > 0 && (p.revents & POLLIN) != 0) {
                c->fd = accept(c->listen_fd, NULL, NULL);
                if (c->fd >= 0) {
                    (void)fcntl(c->fd, F_SETFL, fcntl(c->fd, F_GETFL) | O_NONBLOCK);
                    /* "TCP in ESTABLISHED state" (clause 8.56). */
                    sw = event(0x0Au, (uint8_t)(0x80u | i), -1);
                    return true;
                }
            }
            continue;
        }
        if (!c->gone && c->rx_len < sizeof(c->rx)) {
            ssize_t r = recv(c->fd, &c->rx[c->rx_len], sizeof(c->rx) - c->rx_len, 0);

            if (r > 0) {
                c->rx_len += (size_t)r;
            } else if (r == 0) {
                c->gone = true;
            }
        }
        if (c->rx_len != 0u && !c->told) {
            c->told = true;
            sw = event(0x09u, (uint8_t)(0x80u | i), (c->rx_len > 255u) ? 255 : (int)c->rx_len);
            return true;
        }
        if (c->gone && c->rx_len == 0u) {
            drop_connection(c);
            /* The client went: "TCP in LISTEN state". */
            sw = event(0x0Au, (uint8_t)(0x40u | i), -1);
            return true;
        }
    }
    return false;
}

static void stats(void)
{
    printf("requests=%u https=%u resumed=%u busy=%u step=%u verdict=%u checks_failed=%d\n", card.scws_local->requests,
           card.scws_local->https.requests, card.scws_local->https.resumed, card.scws_local->busy, card.scws_local->https.step,
           card.scws_local->https.verdict, urdos_test_failures);
    fflush(stdout);
}

static const urdos_toolkit_application *const with_scws[] = { &urdos_scws_application, NULL };

int main(int argc, char **argv)
{
    unsigned long turns;
    bool announced = false;
    time_t started = time(NULL);
    static char line[128];
    size_t line_len = 0u;

    if (argc < 4) {
        fprintf(stderr, "usage: urdos-scws-https-probe <credential file|-> <psk identity> <psk key hex>\n");
        return 2;
    }
    if (!load_credential(argv[1])) {
        fprintf(stderr, "the credential file does not read\n");
        return 2;
    }
    psk_identity_len = strlen(argv[2]) < sizeof(psk_identity) ? strlen(argv[2]) : 0u;
    memcpy(psk_identity, argv[2], psk_identity_len);
    psk_key_len = hex_bytes(argv[3], psk_key, sizeof(psk_key));
    listen_fds[0] = listener(&listen_ports[0]);
    listen_fds[1] = listener(&listen_ports[1]);
    if (listen_fds[0] < 0 || listen_fds[1] < 0) {
        fprintf(stderr, "no listening socket\n");
        return 2;
    }
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    CHECK_EQ_U(admin_command("cmd=set&http=on&https=on"), 204u);
    /* The largest page the test store takes, of these (the reference image leaves the platform little flash). */
    {
        static const size_t sizes[] = { 3000u, 2000u, 1500u, 1200u, 900u, 600u };
        size_t i;

        for (i = 0u; i < sizeof(sizes) / sizeof(sizes[0]) && page_len == 0u; i++) {
            if (put_page("/index.html", sizes[i]) == 201u) {
                page_len = sizes[i];
            }
        }
        CHECK(page_len != 0u);
    }
    CHECK_EQ_U(put_page("/bank/a.html", 100u), 201u);
    CHECK_EQ_U(admin_command("cmd=dps&psid=ps2&protocol=https"), 204u);
    CHECK_EQ_U(admin_command("cmd=pr&uri=/bank/*&psid=ps2"), 204u);
    urdos_scws_credential_source = &probe_source;
    urdos_toolkit_applications = with_scws;
    sw = run_hex(TEST_MAXIMAL_PROFILE);
    (void)fcntl(0, F_SETFL, fcntl(0, F_GETFL) | O_NONBLOCK);
    /* Bounded: at most 20 million turns and 300 s. */
    for (turns = 0u; turns < 20000000u && time(NULL) - started < 300; turns++) {
        if ((sw & 0xFF00u) == 0x9100u) {
            char fetch_text[32];

            (void)snprintf(fetch_text, sizeof(fetch_text), "80 12 00 00 %02X", sw & 0xFFu);
            sw = run_hex(fetch_text);
            if (sw == 0x9000u) {
                serve_command();
            }
            continue;
        }
        if (!announced && channels[1].open && channels[2].open) {
            printf("ports %u %u %u\n", listen_ports[0], listen_ports[1], (unsigned)page_len);
            fflush(stdout);
            announced = true;
        }
        if (terminal_turn()) {
            continue;
        }
        {
            struct pollfd p[18];
            nfds_t np = 0u;
            uint8_t i;

            p[np].fd = 0;
            p[np].events = POLLIN;
            p[np++].revents = 0;
            for (i = 1u; i < 8u; i++) {
                if (channels[i].open) {
                    p[np].fd = (channels[i].fd >= 0) ? channels[i].fd : channels[i].listen_fd;
                    p[np].events = POLLIN;
                    p[np++].revents = 0;
                }
            }
            (void)poll(p, np, 20);
            if ((p[0].revents & (POLLIN | POLLHUP)) != 0) {
                ssize_t r = read(0, &line[line_len], sizeof(line) - 1u - line_len);

                if (r <= 0) {
                    break;
                }
                line_len += (size_t)r;
                line[line_len] = '\0';
                {
                    char *nl;

                    while ((nl = strchr(line, '\n')) != NULL) {
                        *nl = '\0';
                        if (strcmp(line, "stats") == 0) {
                            stats();
                        } else if (strcmp(line, "quit") == 0) {
                            stats();
                            return urdos_test_failures == 0 ? 0 : 1;
                        }
                        line_len -= (size_t)(nl + 1 - line);
                        memmove(line, nl + 1, line_len + 1u);
                    }
                    if (line_len >= sizeof(line) - 1u) {
                        line_len = 0u;
                    }
                }
            }
        }
    }
    stats();
    return urdos_test_failures == 0 ? 0 : 1;
}
