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

/* UrdOS on the workstation: the two ends of the link of docs/usb-link.md on a terminal device. */
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#define _XOPEN_SOURCE 700

#include "link.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#include "os.h"
#include "urdos/lifecycle.h"

/* ---- the host end ---- */

void host_link_close(host_link *link)
{
    if (link->fd >= 0) {
        host_os_serial_close(link->fd);
    }
    link->fd = -1;
    link->atr_len = 0u;
}

/*
 * URDOS_LINK_WAIT_FACTOR (1 to 16, default 1) lengthens every wait on the link. The tests that load
 * packages through the link set it (tests/board_link.py): under a sanitizer the last LOAD block,
 * which links and verifies the package, took just over the 5 s of HOST_LINK_APDU_MS with the machine
 * loaded. The identity test through the link sets it too (tests/test_profile_identity.py): it got no
 * answer at factor 1 with the machine at load 49. The tests of the link's own timeouts leave it.
 */
static long wait_factor(void)
{
    static long factor;

    if (factor == 0) {
        const char *text = getenv("URDOS_LINK_WAIT_FACTOR");
        char *end = NULL;
        long value = (text != NULL) ? strtol(text, &end, 10) : 1;

        factor = (text != NULL && (end == text || *end != '\0' || value < 1 || value > 16)) ? 1 : value;
    }
    return factor;
}

int host_link_exchange(host_link *link, uint8_t type, const uint8_t *payload, size_t len, urdos_link_frame *answer, int timeout_ms)
{
    static urdos_link_frame request;
    static uint8_t octets[URDOS_LINK_FRAME_MAX];
    size_t n;
    uint64_t deadline = host_os_now_us() / 1000u + (uint64_t)timeout_ms * (uint64_t)wait_factor();
    bool found = false;

    if (link->fd < 0 || len > URDOS_LINK_PAYLOAD_MAX) {
        return -1;
    }
    request.type = type;
    request.sequence = ++link->sequence;
    request.length = (uint16_t)len;
    if (len > 0u) {
        memcpy(request.payload, payload, len);
    }
    n = urdos_link_encode(&request, octets, sizeof(octets));
    if (n == 0u || host_os_serial_write(link->fd, octets, n) != 0) {
        host_link_close(link);
        return -1;
    }
    while (!found) {
        uint8_t chunk[512];
        uint64_t now = host_os_now_us() / 1000u;
        int got;

        got = (now < deadline) ? host_os_serial_read(link->fd, chunk, sizeof(chunk), (int)(deadline - now)) : HOST_OS_TIMEOUT;
        if (got == HOST_OS_AGAIN) {
            continue;
        }
        /* No answer in time, or a terminal that hung up without anything left to read. */
        if (got <= 0) {
            host_link_close(link);
            return -1;
        }
        for (int i = 0; i < got; i++) {
            if (urdos_link_rx_octet(&link->rx, chunk[i]) && !found && link->rx.frame.sequence == request.sequence &&
                (link->rx.frame.type == (uint8_t)(type | URDOS_LINK_ANSWER) || link->rx.frame.type == URDOS_LINK_ERROR)) {
                /* An answer to an earlier request that came too late carries another sequence number: passed over. */
                *answer = link->rx.frame;
                found = true;
            }
        }
    }
    return 0;
}

int host_link_open(host_link *link, const char *path)
{
    urdos_link_frame answer;
    size_t n;

    memset(link, 0, sizeof(*link));
    link->path = path;
    link->fd = host_os_serial_open(path);
    if (link->fd < 0) {
        return -1;
    }
    urdos_link_rx_reset(&link->rx);
    if (host_link_exchange(link, URDOS_LINK_HELLO, NULL, 0u, &answer, HOST_LINK_HELLO_MS) != 0) {
        return -1;
    }
    /* The version, the ATR with its length, the name. */
    if (answer.type != (URDOS_LINK_HELLO | URDOS_LINK_ANSWER) || answer.length < 2u || answer.payload[0] != URDOS_LINK_VERSION ||
        answer.payload[1] > sizeof(link->atr) || 2u + (size_t)answer.payload[1] > answer.length) {
        host_link_close(link);
        return -1;
    }
    link->atr_len = answer.payload[1];
    memcpy(link->atr, &answer.payload[2], link->atr_len);
    n = answer.length - 2u - link->atr_len;
    if (n >= sizeof(link->name)) {
        n = sizeof(link->name) - 1u;
    }
    memcpy(link->name, &answer.payload[2u + link->atr_len], n);
    link->name[n] = '\0';
    return 0;
}

/* ---- the card end ---- */

#ifdef _WIN32
/* Windows has no pseudo terminal that takes octets as they are, so no board is played there: --link to a real one works. */
int host_link_serve(urdos_card *card, const char *alias, volatile sig_atomic_t *stop)
{
    (void)card;
    (void)alias;
    (void)stop;
    fprintf(stderr, "urdos-host: --serve-link needs a pseudo terminal, which Windows does not have\n");
    return -1;
}
#else

int host_link_serve(urdos_card *card, const char *alias, volatile sig_atomic_t *stop)
{
    static urdos_link_rx rx;
    static urdos_link_frame answer;
    static uint8_t octets[URDOS_LINK_FRAME_MAX];
    int master;
    int slave;
    const char *name;
    bool terminated = false;

    /* The board's start: a TERMINATED card starts no USB device, so no terminal is made for it (urdos/lifecycle.h). */
    if (urdos_board_silent(card)) {
        fprintf(stderr, "urdos-host: the card is TERMINATED: the board gives no ATR and answers nothing\n");
        return HOST_LINK_TERMINATED;
    }
    master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0 || grantpt(master) != 0 || unlockpt(master) != 0 || (name = ptsname(master)) == NULL) {
        fprintf(stderr, "urdos-host: no pseudo terminal for the link\n");
        return -1;
    }
    /* Held open here, so that the terminal stays while no host has it open and keeps its mode. */
    slave = open(name, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (slave < 0) {
        return -1;
    }
    host_os_serial_raw(slave);
    if (alias != NULL) {
        unlink(alias);
        if (symlink(name, alias) != 0) {
            fprintf(stderr, "urdos-host: can not name the link %s\n", alias);
            return -1;
        }
    }
    printf("urdos-host: link on %s\n", name);
    fflush(stdout);
    urdos_link_rx_reset(&rx);
    while (!*stop) {
        uint8_t chunk[512];
        ssize_t got = read(master, chunk, sizeof(chunk));

        if (got <= 0) {
            if (got < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        for (ssize_t i = 0; i < got; i++) {
            if (urdos_link_rx_octet(&rx, chunk[i])) {
                size_t n;

                urdos_link_answer(card, "UrdOS on the workstation", &rx.frame, &answer);
                n = urdos_link_encode(&answer, octets, sizeof(octets));
                if (n == 0u || host_os_serial_write(master, octets, n) != 0) {
                    return -1;
                }
                /* The command that terminated the card has its answer; nothing after it is answered (ports/pico2/main.c). */
                if (urdos_board_silent(card)) {
                    fprintf(stderr, "urdos-host: the card is TERMINATED: the board answers nothing more\n");
                    terminated = true;
                    break;
                }
            }
        }
        if (terminated) {
            break;
        }
    }
    if (alias != NULL) {
        unlink(alias);
    }
    close(slave);
    close(master);
    if (terminated) {
        return HOST_LINK_TERMINATED;
    }
    return *stop ? 0 : -1;
}
#endif
