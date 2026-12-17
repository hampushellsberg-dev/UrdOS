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
 * UrdOS on the workstation: the card as a process.
 *
 *   urdos-host --image <file> --vpcd [host[:port]]   connect to a virtual PC/SC reader (vpcd) and be its card
 *   urdos-host ... --vpcd [host[:port]] --stay        the same, and when the reader goes away (a PC/SC service that
 *                                                     ends when nobody uses it takes its virtual reader along) wait
 *                                                     for it and connect again, like a card left in its reader
 *   urdos-host --flash <file> ...                     the same card on a store in a flash file (urdos-mkimage --flash):
 *                                                     what it writes is in the file after every operation
 *   urdos-host --image <file> --stdin                read commands from standard input, one per line:
 *                                                    on, off, reset, atr, or a command APDU in hex
 *   urdos-host ... --noise <file> (--vpcd | --stdin)  read the noise for the card's seed from this file
 *   urdos-host ... --jc-every-native ...             (tests) a LOAD links every row of the resident API as built,
 *                                                    a STUB until A7 and A8 build them; without it only the card's own rows
 *   urdos-host ... --bench <spec> ...                (a build with the meson option bench_power only) the power
 *                                                    bench's model (ports/host/bench.h), after --jc-every-native
 *   urdos-host ... [--t1] [--lsi | --mep] (--vpcd ... | --stdin)  the reader runs T = 1: the ATR offers it, and every
 *                                                    answer is the R-APDU of TS 102 221 v18.4 clause 7.3.2, its data with
 *                                                    its status (no '61 XX' or '6C XX'); --lsi: the card is the one LSE
 *                                                    of the LSE base (clause 7.5), LSIs indicated for every card session;
 *                                                    --mep (a flash file and a build with the meson
 *                                                    option mep): the LSE base over a card for each
 *                                                    eSIM Port of the platform, port 0 the card above
 *   urdos-host ... --log <file> ...                   write every power event and command with its answer to this file, one per
 *                                                    line in the form --stdin reads ("on", "off", "reset", "<command> <answer>")
 *                                                    in the place of the operating system's source
 *   urdos-host --link <device> (--vpcd ... | --stdin) the same, for the card on a board at the end of the
 *                                                    link of docs/usb-link.md (a USB serial device): the
 *                                                    card is not in this process
 *   urdos-host --flash <file> --firmware <region> ...  the eUICC OS Update's region beside the store
 *                                                    (ports/host/osu_host.h): the boot code's decision at the start,
 *                                                    the factory reset an update owes before the store is mounted, the
 *                                                    update application and osUpdateSupport; without it nothing changes
 *   urdos-host (--image <file> | --flash <file> | --link <device>) --self-test [last] (register page UX-92)
 *                                                    the card's self-test: the known answers of
 *                                                    urdos/selftest.h on the card's CPU, this process's or
 *                                                    the board's (the link's request SELF_TEST), one line
 *                                                    per test and a summary; with "last" the board's last
 *                                                    report (its start's) without a run. Ends with 0 when no
 *                                                    test failed, 1 when one did, 3 when the link is lost
 *   urdos-host (--image | --flash) <file> --serve-link [<name>] play the board: the card answers
 *                                                    the link on a pseudo terminal, named on
 *                                                    standard output and at <name>; a TERMINATED
 *                                                    card answers nothing, as on the Pico 2, and
 *                                                    the program says why on stderr and ends with 4
 *
 * When the link is lost (the board is reset or unplugged, or no answer comes in time) nothing is
 * answered for the card: a line of standard input gets '!link' and the program ends with 3; the
 * reader is left as by a card taken out, and with --stay the card comes back to it once the
 * board answers again.
 *
 * The image is a card's storage as urdos-mkimage writes it. It is loaded into memory; what the
 * card writes stays in the process, across resets and power cycles, and is gone when it ends.
 *
 * Random numbers: the card's seed is in the image or the flash file, and the operating system's
 * random source is the port's noise, read as samples through the entropy source of urdos/entropy.h
 * (1024 octets for the start-up test at every power-on and reset, 43 conditioned into 32 bytes at the
 * first use in a card session); a source that cannot be read or fails a health test stops the card's
 * random numbers, it is not passed over. --noise <file>: 32 bytes of that file instead. With --image
 * the seed the card replaces is gone with the process, so two runs start from the same stored seed
 * and differ by the operating system's bytes alone; with --flash the replaced seed is in the file.
 *
 * The vpcd protocol as its driver speaks it: every message is a 16-bit big-endian length and
 * that many bytes. A one-byte message from the reader is a control: 0 power off, 1 power on,
 * 2 reset, 4 "send the ATR". Anything longer is a command APDU, answered with the response
 * APDU. Only the ATR request and APDUs are answered.
 */
#define _POSIX_C_SOURCE 200809L

#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "urdos/atr.h"
#include "urdos/card.h"
#include "urdos/entropy.h"
#include "urdos/iso_t1.h"
#include "urdos/lsi.h"
#include "urdos/mep.h"
#include "urdos/selftest.h"
#include "urdos/applet_rt.h"
#include "flash.h"
#include "link.h"
#include "os.h"
#include "osu_host.h"
#include "slot.h"
#include "storage.h"
/* The BIP agent in every default build. */
#include "urdos/bip.h"
/* The USAT Interpreter and its receiver in every build of urdos-host. */
#include "urdos/scws.h"
#include "urdos/usat_admin.h"
#include "urdos/usat_machine.h"
#if URDOS_IPAE
#include "urdos/esipa.h"
#include "urdos/ipae.h"
#include "urdos/scp81.h"
#include "urdos/toolkit.h"
#endif
#ifndef URDOS_BENCH_POWER
#define URDOS_BENCH_POWER 0
#endif
#if URDOS_BENCH_POWER
#include "bench.h"
#endif
#if URDOS_BIP_ECHO
#include "echo.h"
#endif

#define VPCD_DEFAULT_HOST "127.0.0.1"
#define VPCD_DEFAULT_PORT "35963"
#define VPCD_CTRL_OFF 0u
#define VPCD_CTRL_ON 1u
#define VPCD_CTRL_RESET 2u
#define VPCD_CTRL_ATR 4u

static urdos_card g_card;
/*
 * --mep, the LSE base over a card for each eSIM Port of the build (urdos/mep.h URDOS_MEP_ENABLED_MAX) on
 * the one platform of the flash file: port 0 is g_card, the others these, each with its own file system
 * and table. They run no applet and have no download place, IPAe or optional application (UX-95).
 */
static urdos_card g_ports[URDOS_MEP_ENABLED_MAX];
static urdos_fs g_port_fs[URDOS_MEP_ENABLED_MAX];
static urdos_profile g_port_profile[URDOS_MEP_ENABLED_MAX];
static uint16_t g_port_table[URDOS_MEP_ENABLED_MAX][HOST_FLASH_LOGICAL_MAX];
/* The reader's T = 1 and the LSE base over the one card (--t1, --lsi). */
static bool g_t1;
static bool g_lsi_on;
static urdos_lsi g_lsi;
static host_storage g_storage;
static host_flash g_flash;
static host_slot g_slot;
static urdos_fs g_fs;
/* --firmware: the eUICC OS Update's region beside the flash file (ports/host/osu_host.h). */
static host_osu g_osu;

/*
 * The applet runtime on a flash file, the port's (urdos/applet_rt.h
 * urdos_applet_rt_port): the runtime, its fault response's latch, for the ISD-A and the
 * enabled profile an area of each kind with a table of 256 units (the image tool's rooms
 * are 256 for a heap and 128 for a package area). A build without the runtime gives none.
 */
static void applet_rt_give(void)
{
    urdos_card_set_applet_rt(&g_card, urdos_applet_rt_port(false));
}

/* Set by SIGINT and SIGTERM: the card that stays with its reader ends at the next message. */
static volatile sig_atomic_t g_stop;

/* ---- the card: in this process, or on a board at the end of the link ---- */

static host_link g_link;
static bool g_linked;
/* Set when an exchange over the link found no card: what follows is a card taken out. */
static bool g_link_lost;
/* --log: the run's events and exchanges, for a replay through --stdin. */
static FILE *g_log;

static void log_hex(const uint8_t *bytes, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        fprintf(g_log, "%02X", bytes[i]);
    }
}

/* Power on, power off or a warm reset (the link's request types). 0, or -1 when the link is lost. */
#if URDOS_BIP_ECHO
/* The last verdict of the run: a reset after it starts the echo over, and the end of the run still names it. */
static char g_echo_verdict[160];

/* The echo's state on stderr, one line each time it changes (ports/host/echo.h). */
static void echo_changed(void)
{
    static char last[160];
    char now[160];

    urdos_echo_describe(now, sizeof(now));
    if (strcmp(now, last) != 0) {
        fprintf(stderr, "urdos-host: echo: %s\n", now);
        memcpy(last, now, sizeof(last));
    }
    if (urdos_echo_now()->verdict != URDOS_ECHO_NONE) {
        memcpy(g_echo_verdict, now, sizeof(g_echo_verdict));
    }
}
#endif

/* At the end of a run: where the echo stands (its verdict or the step it waits at), and the run's last verdict. */
static void report_echo(void)
{
#if URDOS_BIP_ECHO
    char now[160];

    if (!g_linked) {
        urdos_echo_describe(now, sizeof(now));
        fprintf(stderr, "urdos-host: echo at the end: %s; the run's last verdict: %s\n", now,
                (g_echo_verdict[0] != '\0') ? g_echo_verdict : "none");
    }
#endif
}

static int card_power(uint8_t type)
{
    urdos_link_frame answer;

    if (g_log != NULL) {
        fprintf(g_log, "%s\n", (type == URDOS_LINK_POWER_ON) ? "on" : (type == URDOS_LINK_POWER_OFF) ? "off" : "reset");
        (void)fflush(g_log);
    }

    if (!g_linked) {
        if (g_lsi_on) {
            /* No PPS on this reader: LSIs are taken as indicated for each card session (clause 7.5), the protocol as --t1 says. */
            if (type == URDOS_LINK_POWER_OFF) {
                urdos_lsi_power_off(&g_lsi);
            } else {
                urdos_lsi_power(&g_lsi, type == URDOS_LINK_POWER_ON, true);
            }
            g_lsi.t1 = g_t1;
        } else if (type == URDOS_LINK_POWER_ON) {
            urdos_card_power_on(&g_card);
        } else if (type == URDOS_LINK_POWER_OFF) {
            urdos_card_power_off(&g_card);
        } else {
            urdos_card_reset(&g_card);
        }
#if URDOS_BIP_ECHO
        /* A new card session, a new echo. */
        if (type != URDOS_LINK_POWER_OFF) {
            urdos_echo_reset();
            echo_changed();
        }
#endif
        return 0;
    }
    if (host_link_exchange(&g_link, type, NULL, 0u, &answer, HOST_LINK_POWER_MS) != 0) {
        g_link_lost = true;
        return -1;
    }
    /* The ATR of the answer to a power on or a reset is the one a reader asks for next. */
    if (answer.type == (uint8_t)(type | URDOS_LINK_ANSWER) && type != URDOS_LINK_POWER_OFF && answer.length <= sizeof(g_link.atr)) {
        memcpy(g_link.atr, answer.payload, answer.length);
        g_link.atr_len = answer.length;
    }
    return 0;
}

static size_t card_atr(uint8_t *out, size_t cap)
{
    size_t n;

    if (!g_linked) {
        return urdos_card_atr(&g_card, out, cap);
    }
    n = (g_link.atr_len < cap) ? g_link.atr_len : cap;
    memcpy(out, g_link.atr, n);
    return n;
}

/* The response APDU and its length in *got, 0 for a card that is off. 0, or -1 when the link is lost. */
static int card_apdu(const uint8_t *apdu, size_t len, uint8_t *out, size_t cap, size_t *got)
{
    urdos_link_frame answer;

    *got = 0u;
    if (!g_linked) {
        if (g_t1) {
            *got = urdos_t1_apdu(&g_card, g_lsi_on ? &g_lsi : NULL, URDOS_LSI_SELECTED, apdu, len, out, cap);
        } else if (g_lsi_on) {
            *got = urdos_lsi_apdu(&g_lsi, URDOS_LSI_SELECTED, apdu, len, out, cap);
        } else {
            *got = urdos_card_apdu(&g_card, apdu, len, out, cap);
        }
#if URDOS_BIP_ECHO
        echo_changed();
#endif
        if (g_log != NULL) {
            log_hex(apdu, len);
            fputc(' ', g_log);
            log_hex(out, *got);
            fputc('\n', g_log);
            (void)fflush(g_log);
        }
        return 0;
    }
    if (host_link_exchange(&g_link, URDOS_LINK_APDU, apdu, len, &answer, HOST_LINK_APDU_MS) != 0) {
        g_link_lost = true;
        return -1;
    }
    /* An ERROR is the card that is off, as urdos_card_apdu answers nothing then. */
    if (answer.type == (URDOS_LINK_APDU | URDOS_LINK_ANSWER) && answer.length <= cap) {
        memcpy(out, answer.payload, answer.length);
        *got = answer.length;
    }
    return 0;
}

static void on_stop(int number)
{
    (void)number;
    g_stop = 1;
}

static int read_all(int fd, uint8_t *buf, size_t len)
{
    size_t got = 0u;

    while (got < len) {
        int n;

        /*
         * A stop that comes between the test of g_stop and a read that blocks would be lost, and the read
         * would wait for a reader that sends nothing more: wait in slices and look at g_stop between them
         * (seen under load, the endpoint test's "did not end when stopped in front of a reader").
         */
        if (g_stop) {
            return -1;
        }
        n = host_os_socket_read(fd, buf + got, len - got, 200);
        if (n == HOST_OS_TIMEOUT || n == HOST_OS_AGAIN) {
            continue;
        }
        if (n <= 0) {
            return n;
        }
        got += (size_t)n;
    }
    return 1;
}

static int send_message(int fd, const uint8_t *payload, size_t len)
{
    uint8_t head[2];

    head[0] = (uint8_t)(len >> 8);
    head[1] = (uint8_t)(len & 0xFFu);
    if (host_os_socket_write(fd, head, sizeof(head)) != 0) {
        return -1;
    }
    return host_os_socket_write(fd, payload, len);
}

/*
 * A message longer than a short APDU goes to the card only in the extended form the applet
 * runtime takes ('00' and a two-octet Lc that is not zero, its data, and a two-octet Le or none);
 * anything else that long has a wrong length, answered here without touching the card state.
 */
static bool extended_form(const uint8_t *apdu, size_t len)
{
    size_t lc;

    if (len < 8u || len > URDOS_EXT_COMMAND_MAX || apdu[4] != 0u) {
        return false;
    }
    lc = ((size_t)apdu[5] << 8) | apdu[6];
    return lc != 0u && (len == 7u + lc || len == 9u + lc);
}

static int serve_vpcd(int fd)
{
    static uint8_t in[65536];
    /* A response of extended length (urdos/card.h URDOS_EXT_RESPONSE_MAX). */
    static uint8_t out[URDOS_EXT_RESPONSE_MAX];
    uint8_t head[2];

    for (;;) {
        size_t len;
        int rc = read_all(fd, head, sizeof(head));

        if (rc <= 0) {
            return rc;
        }
        len = ((size_t)head[0] << 8) | head[1];
        if (len == 0u) {
            continue;
        }
        rc = read_all(fd, in, len);
        if (rc <= 0) {
            return rc;
        }
        if (len == 1u) {
            switch (in[0]) {
            case VPCD_CTRL_OFF:
                if (card_power(URDOS_LINK_POWER_OFF) != 0) {
                    return -1;
                }
                break;
            case VPCD_CTRL_ON:
                if (card_power(URDOS_LINK_POWER_ON) != 0) {
                    return -1;
                }
                break;
            case VPCD_CTRL_RESET:
                if (card_power(URDOS_LINK_RESET) != 0) {
                    return -1;
                }
                break;
            case VPCD_CTRL_ATR: {
                uint8_t atr[URDOS_ATR_MAX];
                size_t n = card_atr(atr, sizeof(atr));

                if (send_message(fd, atr, n) != 0) {
                    return -1;
                }
                break;
            }
            default:
                break;
            }
            continue;
        }
        if (len > URDOS_COMMAND_MAX && !extended_form(in, len)) {
            /* Longer than any short APDU and in no extended form: wrong length, without touching the card state. */
            out[0] = 0x67u;
            out[1] = 0x00u;
            if (send_message(fd, out, 2u) != 0) {
                return -1;
            }
            continue;
        }
        if (card_apdu(in, len, out, sizeof(out), &len) != 0) {
            return -1;
        }
        if (send_message(fd, out, len) != 0) {
            return -1;
        }
    }
}

static int connect_vpcd(const char *target)
{
    char host[256];
    const char *port = VPCD_DEFAULT_PORT;

    snprintf(host, sizeof(host), "%s", (target != NULL && target[0] != '\0') ? target : VPCD_DEFAULT_HOST);
    {
        char *colon = strrchr(host, ':');

        if (colon != NULL) {
            *colon = '\0';
            port = colon + 1;
        }
    }
    return host_os_connect(host, port);
}

static int hex_value(int c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static void print_hex(const uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        printf("%02X", data[i]);
    }
    printf("\n");
    fflush(stdout);
}

static int serve_stdin(void)
{
    /* A line of hex for a command of extended length, and its response. */
    static char line[2u * URDOS_EXT_COMMAND_MAX + 64u];
    static uint8_t apdu[URDOS_EXT_COMMAND_MAX + 8u];
    static uint8_t out[URDOS_EXT_RESPONSE_MAX];

    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t n = 0u;
        size_t i;
        int bad = 0;

        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        if (strcmp(line, "on") == 0 || strcmp(line, "off") == 0 || strcmp(line, "reset") == 0) {
            uint8_t type = (line[1] == 'n') ? URDOS_LINK_POWER_ON : (line[0] == 'o') ? URDOS_LINK_POWER_OFF : URDOS_LINK_RESET;

            if (card_power(type) != 0) {
                printf("!link\n");
                fflush(stdout);
                return 3;
            }
            continue;
        }
        if (strcmp(line, "atr") == 0) {
            n = card_atr(out, sizeof(out));
            print_hex(out, n);
            continue;
        }
        for (i = 0u; line[i] != '\0'; i++) {
            int hi;
            int lo;

            if (line[i] == ' ') {
                continue;
            }
            hi = hex_value((unsigned char)line[i]);
            lo = (line[i + 1u] != '\0') ? hex_value((unsigned char)line[i + 1u]) : -1;
            if (hi < 0 || lo < 0 || n >= sizeof(apdu)) {
                bad = 1;
                break;
            }
            apdu[n++] = (uint8_t)((hi << 4) | lo);
            i++;
        }
        if (bad) {
            printf("?\n");
            fflush(stdout);
            continue;
        }
        if (n > URDOS_COMMAND_MAX && !extended_form(apdu, n)) {
            printf("6700\n");
            fflush(stdout);
            continue;
        }
        if (card_apdu(apdu, n, out, sizeof(out), &n) != 0) {
            printf("!link\n");
            fflush(stdout);
            return 3;
        }
        print_hex(out, n);
    }
    return 0;
}

/*
 * The port's noise for the card's seed: the operating system's random source, whole or not at
 * all. --noise names another file to read it from, for a run that has to be repeatable or has
 * to see the source fail.
 */
static const char *g_noise_path;

/*
 * Without --noise the operating system's random source is the card's noise source, read as samples of one octet and
 * run through the entropy source of urdos/entropy.h (NIST SP 800-90B: start-up test at every power-on and reset, the
 * continuous tests on every sample, SHA-256 as conditioner). Its output is conditioned already, so the claim of 7.5
 * bits a sample is below what it gives (docs/entropy-source.md 3.2.2); alpha 2^-40 a sample and test. A file named
 * by --noise stands in for the entropy source's output, outside it: a run that has to be repeatable or see it fail.
 */
static urdos_entropy g_entropy;

static bool os_samples(void *context, uint8_t *out, size_t count)
{
    (void)context;
    return host_os_random(out, count);
}

static const urdos_entropy_claim g_entropy_claim = { os_samples, NULL, 8u, 7500u, 40u };

static bool os_noise(void *context, uint8_t *out, size_t cap, size_t *got)
{
    FILE *source = fopen(g_noise_path, "rb");
    size_t n;

    (void)context;
    if (source == NULL) {
        return false;
    }
    n = fread(out, 1u, cap, source);
    fclose(source);
    if (n != cap) {
        return false;
    }
    *got = n;
    return true;
}

/* What the session cost the flash: the figure the store's wear estimate is made from. */
static void report_flash(bool flash)
{
    if (flash) {
        fprintf(stderr, "urdos-host: flash: %lu pages programmed, %lu units erased in this run\n", g_flash.programs, g_flash.erases);
    }
}

#define USAGE                                                                                                        \
    "usage: urdos-host (--image <file> | --flash <file> [--firmware <region>]) [--log <file>] [--noise <file>] [--t1] [--lsi | --mep] (--vpcd [host[:port]] [--stay] | --stdin | --serve-link [<name>] | --self-test [last])\n" \
    "       urdos-host --link <device> (--vpcd [host[:port]] [--stay] | --stdin | --self-test [last])\n"

/*
 * Register page UX-92: the card's self-test, in this process or on the board at the end of the link
 * (its request SELF_TEST; `last`: the board's last report, without a run). One line per test, then a
 * summary. 0 when no test failed, 1 when one did or the answer is no report, 3 when the link is lost.
 */
static int self_test(bool last)
{
    static const char *const results[] = { "pass", "FAIL", "not looked at", "none", "not run" };
    urdos_selftest_report report;
    unsigned counts[5] = { 0u, 0u, 0u, 0u, 0u };
    unsigned i;

    if (g_linked) {
        static const uint8_t ask_last[1] = { URDOS_LINK_SELF_TEST_LAST };
        urdos_link_frame answer;

        if (host_link_exchange(&g_link, URDOS_LINK_SELF_TEST, last ? ask_last : NULL, last ? 1u : 0u, &answer,
                                              HOST_LINK_SELF_TEST_MS) != 0) {
            fprintf(stderr, "urdos-host: the link is lost\n");
            return 3;
        }
        if (answer.type != (URDOS_LINK_SELF_TEST | URDOS_LINK_ANSWER) || !urdos_selftest_decode(answer.payload, answer.length, &report)) {
            fprintf(stderr, "urdos-host: the card answered the self-test with no report (type %02X, %u octets)\n", answer.type,
                    (unsigned)answer.length);
            return 1;
        }
    } else if (last) {
        report = *urdos_selftest_last();
    } else {
        (void)urdos_selftest_run(&g_card, URDOS_SELFTEST_ALL, &urdos_selftest_builtin, &report);
    }
    if (report.count == 0u) {
        printf("self-test: no run yet\n");
        return 0;
    }
    for (i = 0u; i < report.count; i++) {
        const char *name = urdos_selftest_name(i);

        counts[report.result[i]]++;
        printf("%2u %-13s %9lu us  %s\n", i, results[report.result[i]], (unsigned long)report.micros[i], (name != NULL) ? name : "(a test this build does not name)");
    }
    printf("self-test: %u passed, %u failed, %u not looked at, %u with nothing to test, %u not run, in %lu us\n", counts[0], counts[1], counts[2],
           counts[3], counts[4], (unsigned long)report.total_micros);
    return (counts[URDOS_SELFTEST_FAIL] == 0u) ? 0 : 1;
}

/*
 * The toolkit applications of each build: SCP81's in all of them, after the build's own.
 * The IPAe with its ESipa client is in the default list, before SCP81 (meson option
 * ipae, true by default; false builds a card without it, as the echo variant is).
 */
/*
 * The BIP agent (core/src/cattp_link.c; the PUSH of TS 102 226 and the sessions it drives) in every
 * default build, after SCP81 as the every-option list orders them. The IPAe stays first: the runtime
 * gives the proactive slot to the applications in this order, and the IPAe's attempts are the card's own
 * polling. The three ask for their events together (one SET UP EVENT LIST, the union, core/src/toolkit.c
 * events_asked) and each reads only the channel it opened; a terminal with fewer channels than they want
 * answers the later OPEN CHANNEL '3A 01', which each takes as a failure of that attempt.
 */
/*
 * The USAT Interpreter (urdos_ui_application, register page UX-56) is in the list of every build of
 * urdos-host, under no option, after the IPAe and before SCP81 as ports/pico2/main.c's every-option
 * list orders them; its receiver of the TAR range 'B2 00 00' to 'B2 00 FF' (TS 31.114 v8.0.0 Table
 * 5.1) with it. Not personalised, it publishes no menu entry and no event and sends nothing. The
 * echo variant keeps its own list of the echo and SCP81, and with it no range receiver: a receiver
 * whose application is not in the list would take messages that nothing renders.
 */
/*
 * The USAT Interpreter is a build option (meson usat_interpreter, on by default for the
 * workstation): without it neither it nor its receiver is listed, and no memory is given for it.
 * The SCWS local server and the eCAT client are listed in no urdos-host list; their memory is
 * given in a build with their options, so that the workstation's card is the one the tests hold.
 */
static const urdos_toolkit_application *const host_applications[] = {
#if URDOS_IPAE
    &urdos_ipae_application,
#endif
#if URDOS_HAS_USAT_INTERPRETER
    &urdos_ui_application,
#endif
    &urdos_scp81_application, &urdos_bip_agent_application, NULL
};
static const urdos_ota_range_receiver *const host_range_receivers[] = {
#if URDOS_HAS_USAT_INTERPRETER
    &urdos_ui_receiver,
#endif
    NULL
};
#if URDOS_HAS_SCWS_LOCAL
static urdos_scws_local g_scws_local;
#endif
#if URDOS_HAS_USAT_INTERPRETER
static urdos_ui_octets g_ui;
#endif
#if URDOS_HAS_ECAT
static urdos_ecat g_ecat;
#endif

/* The optional applications' RAM, after urdos_card_init (which leaves the card without it). */
static void host_give_applications(void)
{
#if URDOS_HAS_SCWS_LOCAL
    urdos_scws_local_attach(&g_card, &g_scws_local);
#endif
#if URDOS_HAS_USAT_INTERPRETER
    urdos_ui_attach(&g_card, &g_ui);
#endif
#if URDOS_HAS_ECAT
    urdos_ecat_attach(&g_card, &g_ecat);
#endif
}
#if URDOS_BIP_ECHO
static const urdos_toolkit_application *const host_echo_applications[] = { &urdos_echo_application, &urdos_scp81_application, NULL };
static const urdos_ota_range_receiver *const host_echo_range_receivers[] = { NULL };
#endif

/* Until the card on the board answers the link again, or a signal comes. */
static bool wait_for_link(const char *device)
{
    while (!g_stop) {
        if (host_link_open(&g_link, device) == 0) {
            g_link_lost = false;
            return true;
        }
        host_os_sleep_ms(300u);
    }
    return false;
}

int main(int argc, char **argv)
{
    const char *image = NULL;
    const char *device = NULL;
    bool flash = false;
    bool stay = argc > 1 && strcmp(argv[argc - 1], "--stay") == 0;
    const urdos_storage *storage = &g_storage.api;
    int at = 3;
    const char *firmware = NULL;

    urdos_selftest_clock = host_os_now_us;
    if (argc >= 3 && (strcmp(argv[1], "--image") == 0 || strcmp(argv[1], "--flash") == 0)) {
        image = argv[2];
    } else if (argc >= 3 && strcmp(argv[1], "--link") == 0) {
        device = argv[2];
    } else {
        fputs(USAGE, stderr);
        return 2;
    }
    /* --firmware <region> comes right after --flash <file>; with --image or --link there is no store to reset. */
    if (argc > at + 1 && strcmp(argv[at], "--firmware") == 0) {
        if (strcmp(argv[1], "--flash") != 0) {
            fputs(USAGE, stderr);
            return 2;
        }
        firmware = argv[at + 1];
        at += 2;
    }
    if (device != NULL) {
        g_linked = true;
        if (host_link_open(&g_link, device) != 0) {
            g_link_lost = true;
            if (!stay) {
                fprintf(stderr, "urdos-host: no card answers the link on %s\n", device);
                return 1;
            }
        }
    } else {
        if (strcmp(argv[1], "--flash") == 0) {
            /* With --firmware the store is mounted only after the factory reset it may owe (below). */
            if ((firmware != NULL ? host_flash_open_unmounted(&g_flash, image) : host_flash_open(&g_flash, image)) != 0) {
                return 1;
            }
            flash = true;
        } else if (host_storage_load(&g_storage, image) != 0) {
            return 1;
        }
        /*
         * A flash file whose life-cycle unit says TERMINATED: no store is started; the
         * card carries the wipe on and answers the ATR and '6E 00' to every command.
         */
        if (flash && g_flash.terminated) {
            urdos_card_init(&g_card, &urdos_build_features, NULL);
            (void)urdos_card_set_lifecycle(&g_card, &g_flash.lc_api, &g_flash.api);
            fprintf(stderr, "urdos-host: %s holds a TERMINATED card\n", image);
            /* A TERMINATED card is not made again from the carry: its wipe stands, and a carry written before it is wiped too. */
            if (firmware != NULL) {
                if (host_osu_open(&g_osu, firmware, &g_flash.api, &g_flash.lc_api) != 0) {
                    return 1;
                }
                (void)urdos_osu_wipe(g_osu.medium.flash, g_osu.medium.carry_at, g_osu.medium.carry_size, g_osu.unit);
            }
        } else {
            /*
             * ports/pico2/main.c's order: the boot code's decision on the region, then
             * the factory reset an update owes, before the store's platform is mounted
             * and the card answers anything. Not done: the card does not start.
             */
            if (firmware != NULL) {
                urdos_platform_memory memory = { g_slot.platform_table, HOST_PLATFORM_ROOM_MAX, g_slot.bitmap, (uint16_t)sizeof(g_slot.bitmap) };
                urdos_osu_rebuild rebuild = { &g_flash.api, &g_flash.store, g_flash.map, g_flash.logical_pages, &g_slot.platform, &memory,
                                              &g_slot.profile, g_slot.profile_table, HOST_FLASH_LOGICAL_MAX, &g_fs };

                if (host_osu_open(&g_osu, firmware, &g_flash.api, g_flash.has_lc ? &g_flash.lc_api : NULL) != 0) {
                    return 1;
                }
                if (!urdos_osu_factory_reset(&g_osu.medium, &rebuild, g_osu.scratch) && urdos_osu_reset_owed(&g_osu.medium)) {
                    fprintf(stderr, "urdos-host: the factory reset %s owes did not end: the card does not start\n", firmware);
                    return 1;
                }
                if (host_flash_mount(&g_flash) != 0) {
                    fprintf(stderr, "urdos-host: %s holds no store that starts\n", image);
                    return 1;
                }
            }
            /* A flash file holds a platform, the card is its enabled profile of slot 0; an image file is a file system alone. */
            if (flash ? host_slot_open(&g_slot, &g_flash) != 0 : (urdos_fs_mount(&g_fs, storage) != URDOS_FS_OK || urdos_fs_mf(&g_fs) == URDOS_NODE_NONE)) {
                fprintf(stderr, "urdos-host: %s is no card image of this version\n", image);
                return 1;
            }
            urdos_card_init(&g_card, &urdos_build_features, &g_fs);
            host_give_applications();
            /* On a flash file the card is on a platform: an eUICC, with an ISD-R, its files the enabled profile's or the default ones. */
            /* A download is made into a profile beside the card's, with the file system the image tool gives a package (ports/host/package.c). */
            g_slot.place.profile = &g_slot.install_profile;
            g_slot.place.table = g_slot.install_table;
            g_slot.place.entries = HOST_FLASH_LOGICAL_MAX;
            g_slot.place.fs = &g_slot.install_fs;
            g_slot.place.install = &g_slot.install;
            g_slot.place.nodes = 768u;
            g_slot.place.secrets = URDOS_PIN_SLOTS;
            g_slot.place.objects = 32u;
            g_card.place = flash ? &g_slot.place : NULL;
            if (flash && !urdos_card_set_platform(&g_card, &g_slot.platform, &g_slot.profile, g_slot.profile_table, HOST_FLASH_LOGICAL_MAX)) {
                fprintf(stderr, "urdos-host: the platform of %s has no file system for the card\n", image);
                return 1;
            }
            /* The life-cycle unit of a file made; an older file's card cannot terminate. */
            if (flash) {
                (void)urdos_card_set_lifecycle(&g_card, g_flash.has_lc ? &g_flash.lc_api : NULL, &g_flash.api);
            }
            /* The region given to the card (its application, osUpdateSupport), then the start confirmed. */
            if (firmware != NULL) {
                if (!urdos_osu_attach(&g_card, &g_osu.place)) {
                    fprintf(stderr, "urdos-host: the firmware region is not taken\n");
                    return 1;
                }
                if (!urdos_osu_reset_owed(&g_osu.medium)) {
                    (void)urdos_osu_confirm(&g_osu.medium, g_osu.boot.slot);
                }
            }
        }
        if (flash) {
            applet_rt_give();
        }
        /*
         * The SCP81 application (GP Amendment B v1.2, its Administration Sessions and its polling per
         * security domain) is in every build's list, so that both run on the workstation. It asks for
         * events and issues commands only while a session runs or a domain's RAS Polling Parameters say on.
         */
        urdos_toolkit_applications = host_applications;
        urdos_ota_range_receivers = host_range_receivers;
#if URDOS_BIP_ECHO
        /* The build with the echo: its list of applications (ports/host/echo.h), and SCP81's; no range receiver. */
        urdos_toolkit_applications = host_echo_applications;
        urdos_ota_range_receivers = host_echo_range_receivers;
#endif
#if URDOS_IPAE
        /*
         * The IPAe's ESipa side: the ISD-R's SELECT says ipaeSupported, and the IPAe is active
         * for a terminal that declares no IPAd (SGP.32 v1.3 clause 3.8.4); SCP81's timers
         * '05', '07', '08' and owner '53' are apart from the IPAe's '01', '02' and '49'.
         */
        urdos_ipae_esipa_ops = &urdos_esipa_client;
#endif
        if (argc > at + 1 && strcmp(argv[at], "--log") == 0) {
            g_log = fopen(argv[at + 1], "w");
            if (g_log == NULL) {
                fprintf(stderr, "urdos-host: cannot write %s\n", argv[at + 1]);
                return 1;
            }
            at += 2;
        }
        if (argc > at + 1 && strcmp(argv[at], "--noise") == 0) {
            g_noise_path = argv[at + 1];
            at += 2;
        }
        /* T = 1 offered in the ATR and run by the reader (TS 102 221 v18.4 Annex D example 2, clause 7.3.2). */
        if (argc > at && strcmp(argv[at], "--t1") == 0) {
            g_t1 = true;
            g_card.interfaces = (uint8_t)(g_card.interfaces | URDOS_ATR_T1);
            at++;
        }
        /* The LSE base over this one card: MANAGE LSI and LSIs supported in the ATR (clauses 7.5 and 11.1.25). */
        if (argc > at && strcmp(argv[at], "--lsi") == 0) {
            urdos_card *lses[1];

            lses[0] = &g_card;
            g_lsi_on = urdos_lsi_init(&g_lsi, lses, 1u);
            at++;
        } else if (argc > at && strcmp(argv[at], "--mep") == 0) {
            /* The LSE base over an LSE for each eSIM Port of the build, on the flash file's platform. */
            urdos_card *lses[URDOS_MEP_ENABLED_MAX];
            uint8_t port;

            if (!flash || URDOS_MEP_ENABLED_MAX < 2u) {
                fprintf(stderr, "urdos-host: --mep needs --flash and a build with the meson option mep\n");
                return 2;
            }
            lses[0] = &g_card;
            for (port = 1u; port < URDOS_MEP_ENABLED_MAX; port++) {
                urdos_card_init_lse(&g_ports[port], &urdos_build_features, &g_port_fs[port]);
                g_ports[port].interfaces = g_card.interfaces;
                lses[port] = &g_ports[port];
            }
            g_lsi_on = urdos_lsi_init(&g_lsi, lses, (uint8_t)URDOS_MEP_ENABLED_MAX);
            for (port = 1u; g_lsi_on && port < URDOS_MEP_ENABLED_MAX; port++) {
                (void)urdos_card_set_platform(&g_ports[port], &g_slot.platform, &g_port_profile[port], g_port_table[port], HOST_FLASH_LOGICAL_MAX);
            }
            at++;
        }
        if (argc > at && strcmp(argv[at], "--jc-every-native") == 0) {
            /* Every row of the resident API counts as built at LOAD (as the image tool's loadfile line has it). */
            urdos_applet_rt_set_built(g_card.applet_rt, urdos_applet_rt_api_every, NULL);
            at += 1;
        }
#if URDOS_BENCH_POWER
        /* UX-57: the power bench, with a model's values (ports/host/bench.h); --bench <spec> sets the model. */
        {
            const char *bench_spec = NULL;

            if (argc > at + 1 && strcmp(argv[at], "--bench") == 0) {
                bench_spec = argv[at + 1];
                at += 2;
            }
            if (!host_bench_attach(&g_card, bench_spec)) {
                fprintf(stderr, "urdos-host: --bench takes vbus, bor, brownouts=N, vsys=MV, c1=MV, sag=MV, with commas\n");
                return 2;
            }
        }
#endif
        if (g_noise_path != NULL) {
            uint8_t port;

            urdos_card_set_noise_source(&g_card, os_noise, NULL);
            for (port = 1u; g_lsi_on && port < g_lsi.count; port++) {
                urdos_card_set_noise_source(g_lsi.lse[port], os_noise, NULL);
            }
        } else {
            /* A claim the entropy source refuses leaves it unable to give output: the card answers 6F00 to what needs a draw. */
            if (!urdos_entropy_init(&g_entropy, &g_entropy_claim)) {
                fprintf(stderr, "urdos-host: the entropy source refused its claim\n");
            }
            urdos_card_set_entropy(&g_card, &g_entropy);
            {
                uint8_t port;

                for (port = 1u; g_lsi_on && port < g_lsi.count; port++) {
                    urdos_card_set_entropy(g_lsi.lse[port], &g_entropy);
                }
            }
        }
    }

    if (argc > at && strcmp(argv[at], "--self-test") == 0) {
        bool last = argc == at + 2 && strcmp(argv[at + 1], "last") == 0;

        if (argc != at + 1 && !last) {
            fputs(USAGE, stderr);
            return 2;
        }
        return self_test(last);
    }
    if (argc > at && strcmp(argv[at], "--stdin") == 0) {
        int rc = serve_stdin();

        report_flash(flash);
        report_echo();
        return rc;
    }
    if (image != NULL && argc > at && strcmp(argv[at], "--serve-link") == 0) {
        int rc;

        host_os_catch_stop(on_stop);
        rc = host_link_serve(&g_card, (argc > at + 1) ? argv[at + 1] : NULL, &g_stop);
        report_flash(flash);
        report_echo();
        /* Exit 4: the card is TERMINATED and the board it plays stopped answering. */
        return (rc == 0) ? 0 : (rc == HOST_LINK_TERMINATED) ? 4 : 1;
    }
    if (argc > at && strcmp(argv[at], "--vpcd") == 0) {
        const char *target = (argc > at + 1 && strcmp(argv[at + 1], "--stay") != 0) ? argv[at + 1] : NULL;
        int rc = 0;

        if (stay) {
            host_os_catch_stop(on_stop);
        }
        for (;;) {
            int fd;

            /* A card whose link is down is out of its reader until the board answers again. */
            if (g_linked && g_link.fd < 0 && (!stay || !wait_for_link(device))) {
                break;
            }
            fd = connect_vpcd(target);
            if (fd >= 0) {
                rc = serve_vpcd(fd);
                host_os_socket_close(fd);
                /* The reader is gone, and with it the card's supply: the next reader finds a card that is off. */
                if (!g_linked) {
                    urdos_card_power_off(&g_card);
                } else if (!g_link_lost) {
                    (void)card_power(URDOS_LINK_POWER_OFF);
                }
            } else if (!stay) {
                fprintf(stderr, "urdos-host: can not connect to the virtual reader\n");
                return 1;
            }
            if (!stay || g_stop) {
                break;
            }
            host_os_sleep_ms(300u);
            if (g_stop) {
                break;
            }
        }
        report_flash(flash);
        report_echo();
        if (g_link_lost && !stay) {
            fprintf(stderr, "urdos-host: the link to the card on %s is lost\n", device);
            return 3;
        }
        return (stay || rc >= 0) ? 0 : 1;
    }
    fputs(USAGE, stderr);
    return 2;
}
