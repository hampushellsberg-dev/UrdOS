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
 * UrdOS tests: the card's TLS layer (urdos/sc484_tls.h) at the versions of OMA SCWS V1.2.1 clause 12.1
 * (TLS 1.0, 1.1 and 1.2) for a peer that is not ours (tests/scws_tls_peer.py: Python's ssl on OpenSSL at
 * each version). One line in, one line out (the form of tests/sc484_tls_card.c, with the version range):
 *
 *   psk <identity> <key>                 a key the server takes for an identity (hex); "ok"
 *   rsa <certificate> <p> <q> <qinv> <dp> <dq>  the server's RSA credential (hex: DER, then the CRT key of
 *                                        urdos/crypto.h, each part big-endian of half the modulus); "ok" or "error"
 *   server <suites> <low> <high> [big]   a server session (suites: the URDOS_TLS11_BIT_* in hex; versions by minor number;
 *                                        big: with a buffer for records of 2^14, OMA SCWS clause 12.1.3)
 *   resume <suites> <low> <high>         a server session that can resume the last one's session
 *   client <suites> <low> <high> <identity> <key> <mfl>  a client session; its ClientHello waits in "out"
 *   in <hex>                             octets from the peer: "ok", or "fail <alert>" (decimal); application data that
 *                                        waits in a big buffer is read into what "recv" prints, so that all is taken
 *   out                                  what the card sends, hex ("-" for nothing)
 *   send <hex> / recv / close            application data out, application data in (hex or "-"), close_notify
 *   state                                "<state> <suite> <fragment> <resumed> <alert> <version>"
 *   master                               the master secret of an open session, hex
 *
 * Random octets come from /dev/urandom: the test needs no repeatable draw. Keys are test values.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "urdos/crypto.h"
#include "urdos/random.h"
#include "urdos/sc484_tls.h"

#define KEYS 4u

static struct {
    uint8_t identity[URDOS_TLS11_IDENTITY_MAX];
    uint8_t identity_len;
    uint8_t key[URDOS_TLS11_PSK_MAX];
    uint8_t key_len;
    bool weak;
} keys[KEYS];
static unsigned key_count;
static uint8_t certificate[2048];
static uint8_t rsa_parts[5][URDOS_RSA_MODULUS_MAX / 2u];
static urdos_tls11_rsa rsa;
static bool have_rsa;
static urdos_tls11 session;
static uint8_t big[URDOS_TLS11_BUFFER_FOR(URDOS_TLS11_FRAGMENT_LARGE)];
static uint8_t got[40000];
static size_t got_len;
static urdos_tls11 previous;
static uint8_t client_identity[URDOS_TLS11_IDENTITY_MAX];
static uint8_t client_key[URDOS_TLS11_PSK_MAX];

static bool draw(void *context, uint8_t *out, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    bool ok = f != NULL && fread(out, 1u, len, f) == len;

    (void)context;
    if (f != NULL) {
        fclose(f);
    }
    return ok;
}

static bool find(void *context, const uint8_t *identity, uint16_t identity_len, uint8_t *key, uint8_t *key_len, bool *weak)
{
    unsigned i;

    (void)context;
    for (i = 0u; i < key_count; i++) {
        if (keys[i].identity_len == identity_len && memcmp(keys[i].identity, identity, identity_len) == 0) {
            memcpy(key, keys[i].key, keys[i].key_len);
            *key_len = keys[i].key_len;
            *weak = keys[i].weak;
            return true;
        }
    }
    return false;
}

static unsigned hex_digit(char c)
{
    return (c >= 'a') ? (unsigned)(c - 'a' + 10) : (c >= 'A') ? (unsigned)(c - 'A' + 10) : (unsigned)(c - '0');
}

static char *word(char **cursor)
{
    char *at = *cursor;
    char *w;

    while (*at == ' ' || *at == '\n' || *at == '\r') {
        at++;
    }
    if (*at == '\0') {
        *cursor = at;
        return NULL;
    }
    w = at;
    while (*at != '\0' && *at != ' ' && *at != '\n' && *at != '\r') {
        at++;
    }
    if (*at != '\0') {
        *at++ = '\0';
    }
    *cursor = at;
    return w;
}

static size_t hex(char **cursor, uint8_t *out, size_t cap)
{
    char *w = word(cursor);
    size_t n = 0u;

    while (w != NULL && w[0] != '\0' && w[1] != '\0' && n < cap && strcmp(w, "-") != 0) {
        out[n++] = (uint8_t)((hex_digit(w[0]) << 4) | hex_digit(w[1]));
        w += 2;
    }
    return n;
}

static void print(const uint8_t *data, size_t len)
{
    size_t i;

    if (len == 0u) {
        printf("-");
    }
    for (i = 0u; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

static uint8_t number(char **cursor, int base)
{
    char *w = word(cursor);

    return (uint8_t)((w != NULL) ? strtoul(w, NULL, base) : 0u);
}

static urdos_tls11_config server_config(char **cursor)
{
    urdos_tls11_config c;

    memset(&c, 0, sizeof(c));
    c.server = true;
    c.suites = number(cursor, 16);
    c.version_min = number(cursor, 10);
    c.version_max = number(cursor, 10);
    c.fragment_default = URDOS_TLS11_FRAGMENT_MAX;
    c.random = draw;
    c.psk = find;
    c.rsa = have_rsa ? &rsa : NULL;
    {
        char *w = word(cursor);

        if (w != NULL && strcmp(w, "big") == 0) {
            c.buffer = big;
            c.buffer_len = (uint16_t)sizeof(big);
            c.fragment_default = URDOS_TLS11_FRAGMENT_LARGE;
        }
    }
    return c;
}

int main(void)
{
    static char line[81920];
    static uint8_t buffer[40000];

    /* The crypto library's numbers come from the card's arena (core/src/crypto_random.c), as on the card. */
    urdos_crypto_arena_init();
    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *cursor = line;
        char *verb = word(&cursor);

        if (verb == NULL) {
            continue;
        }
        if (strcmp(verb, "psk") == 0 && key_count < KEYS) {
            keys[key_count].identity_len = (uint8_t)hex(&cursor, keys[key_count].identity, sizeof(keys[key_count].identity));
            keys[key_count].key_len = (uint8_t)hex(&cursor, keys[key_count].key, sizeof(keys[key_count].key));
            keys[key_count].weak = false;
            key_count++;
            printf("ok\n");
        } else if (strcmp(verb, "rsa") == 0) {
            size_t lens[5];
            unsigned i;

            rsa.certificate_len = (uint16_t)hex(&cursor, certificate, sizeof(certificate));
            rsa.certificate = certificate;
            for (i = 0u; i < 5u; i++) {
                lens[i] = hex(&cursor, rsa_parts[i], sizeof(rsa_parts[i]));
            }
            rsa.key.p = rsa_parts[0];
            rsa.key.q = rsa_parts[1];
            rsa.key.pq = rsa_parts[2];
            rsa.key.dp = rsa_parts[3];
            rsa.key.dq = rsa_parts[4];
            rsa.key.half = lens[0];
            have_rsa = lens[0] == lens[1] && lens[0] == lens[2] && lens[0] == lens[3] && lens[0] == lens[4];
            printf(have_rsa ? "ok\n" : "error\n");
        } else if (strcmp(verb, "server") == 0) {
            urdos_tls11_config c = server_config(&cursor);

            urdos_tls11_wipe(&session);
            printf(urdos_tls11_start(&session, &c) ? "ok\n" : "error\n");
        } else if (strcmp(verb, "resume") == 0) {
            urdos_tls11_config c = server_config(&cursor);

            previous = session;
            printf(urdos_tls11_resume(&session, &previous, &c) ? "ok\n" : "error\n");
        } else if (strcmp(verb, "client") == 0) {
            urdos_tls11_config c;
            char *mfl;

            memset(&c, 0, sizeof(c));
            c.suites = number(&cursor, 16);
            c.version_min = number(&cursor, 10);
            c.version_max = number(&cursor, 10);
            c.fragment_default = URDOS_TLS11_FRAGMENT_MAX;
            c.random = draw;
            c.identity_len = (uint16_t)hex(&cursor, client_identity, sizeof(client_identity));
            c.identity = client_identity;
            c.key_len = (uint8_t)hex(&cursor, client_key, sizeof(client_key));
            c.key = client_key;
            mfl = word(&cursor);
            c.fragment_request = (uint8_t)((mfl != NULL) ? strtoul(mfl, NULL, 10) : 0u);
            urdos_tls11_wipe(&session);
            printf(urdos_tls11_start(&session, &c) ? "ok\n" : "error\n");
        } else if (strcmp(verb, "in") == 0) {
            size_t n = hex(&cursor, buffer, sizeof(buffer));
            size_t at = 0u;
            unsigned guard;

            for (guard = 0u; at < n && guard < 1000u && session.state != URDOS_TLS11_FAILED; guard++) {
                at += urdos_tls11_take(&session, &buffer[at], n - at);
                if (at < n) {
                    got_len += urdos_tls11_receive(&session, &got[got_len], sizeof(got) - got_len);
                }
            }
            if (session.state != URDOS_TLS11_FAILED && at == n) {
                printf("ok\n");
            } else {
                printf("fail %u\n", (unsigned)session.alert);
            }
        } else if (strcmp(verb, "out") == 0) {
            print(buffer, urdos_tls11_pull(&session, buffer, sizeof(buffer)));
        } else if (strcmp(verb, "send") == 0) {
            size_t n = hex(&cursor, buffer, sizeof(buffer));

            printf(urdos_tls11_send(&session, buffer, n) ? "ok\n" : "error\n");
        } else if (strcmp(verb, "recv") == 0) {
            got_len += urdos_tls11_receive(&session, &got[got_len], sizeof(got) - got_len);
            print(got, got_len);
            got_len = 0u;
        } else if (strcmp(verb, "close") == 0) {
            printf(urdos_tls11_close(&session) ? "ok\n" : "error\n");
        } else if (strcmp(verb, "state") == 0) {
            printf("%u %04x %u %u %u %u\n", (unsigned)session.state, (unsigned)session.suite, (unsigned)session.fragment,
                   session.resumed ? 1u : 0u, (unsigned)session.alert, (unsigned)session.version);
        } else if (strcmp(verb, "master") == 0) {
            uint8_t m[URDOS_TLS11_MASTER];

            if (urdos_tls11_master(&session, m)) {
                print(m, sizeof(m));
            } else {
                printf("-\n");
            }
        } else {
            printf("?\n");
        }
        fflush(stdout);
    }
    urdos_tls11_wipe(&session);
    return 0;
}
