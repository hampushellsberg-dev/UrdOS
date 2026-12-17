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
 * UrdOS tests: the Smartcard Web Server's local transport (core/src/scws_local.c, OMA SCWS V1.2.1 clause 8.1) through the
 * card's APDUs as a terminal sends them: the TERMINAL PROFILE, the OPEN CHANNEL in UICC Server Mode on port 3516 (TS 102
 * 223 v18.3 clause 6.6.27.5), a request in two RECEIVE DATA after Data available, the page in SEND DATA, the CLOSE
 * CHANNEL back to LISTEN (clause 6.4.28), and "http=off" closing the channel for good (clause 14.1.6.1).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/cat.h"
#include "urdos/scws.h"
#include "urdos/toolkit.h"

void test_scws_local(void);

static const urdos_toolkit_application *const scws_apps[] = { &urdos_scws_application, NULL };

static unsigned fetch(unsigned sw)
{
    char text[32];
    if ((sw & 0xFF00u) != 0x9100u) {
        return 0u;
    }
    snprintf(text, sizeof(text), "80 12 00 00 %02X", sw & 0xFFu);
    return run_hex(text);
}

static unsigned respond(const char *objects)
{
    static char text[1200];
    size_t n = 0u;
    for (const char *p = objects; *p != '\0'; p++) {
        n += (*p != ' ') ? 1u : 0u;
    }
    snprintf(text, sizeof(text), "80 14 00 00 %02X 8103%02X%02X%02X 02028281 %s", (unsigned)(n / 2u + 9u), card.proactive.number,
             card.proactive.type, card.proactive.qualifier, objects);
    return run_hex(text);
}

static unsigned data_available(uint8_t length)
{
    char text[96];
    snprintf(text, sizeof(text), "80 C2 00 00 10 D6 0E 990109 82028281 38028100 3701%02X", length);
    return run_hex(text);
}

static void hex_of(char *text, const char *ascii, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        snprintf(&text[2u * i], 3u, "%02X", (unsigned char)ascii[i]);
    }
}

/* What the card's SEND DATA carries ('36' after the two objects every command has), appended to got. */
static void take_sent(char *got, size_t *got_len, size_t cap)
{
    const uint8_t *v = NULL;
    uint16_t vl = 0u;
    /* The objects after 'D0' and its BER length (one octet, or '81' and one). */
    uint16_t at = (card.proactive.len > 1u && card.proactive.command[1] == 0x81u) ? 3u : 2u;
    if (card.proactive.len > at && urdos_cat_object(&card.proactive.command[at], (uint16_t)(card.proactive.len - at), 0x36u, &v, &vl) &&
        *got_len + vl < cap) {
        memcpy(&got[*got_len], v, vl);
        *got_len += vl;
        got[*got_len] = '\0';
    }
}

void test_scws_local(void)
{
    const urdos_toolkit_application *const *saved = urdos_toolkit_applications;
    urdos_scws s;
    urdos_scws_store store;
    static char page[700];
    static uint8_t answer[1024];

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    /* A page of 600 octets in the enabled profile's SCWS, put by its agent. */
    memset(page, 'p', 600u);
    {
        static char put[900];
        int h = snprintf(put, sizeof(put), "PUT /index.html HTTP/1.1\r\nHost: x\r\nContent-Type: text/html\r\nContent-Length: 600\r\n\r\n");
        memcpy(&put[h], page, 600u);
        urdos_scws_request rq;
        test_work_begins();
        CHECK(urdos_scws_card(&card, &s, &store));
        CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)put, (size_t)h + 600u, &rq), URDOS_SCWS_READ_OK);
        urdos_scws_call c = { URDOS_SCWS_VIA_ADMIN, URDOS_SCWS_ISSUER, false, &rq, (const uint8_t *)&put[h], 600u };
        urdos_scws_response rsp = { answer, sizeof(answer), 0u, false, false, 0u, 0u };
        CHECK_EQ_U(urdos_scws_serve(&s, &c, &rsp).status, 201u);
        test_work_ends();
    }
    urdos_toolkit_applications = scws_apps;
    unsigned sw = run_hex(TEST_MAXIMAL_PROFILE);
    /* The runtime's SET UP EVENT LIST for Data available and Channel status, then the OPEN CHANNEL. */
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_SET_UP_EVENT_LIST);
    sw = respond("830100");
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_OPEN_CHANNEL);
    /* "TCP, UICC in server mode" ('03', TS 102 223 v18.3 clause 8.59), port 3516 ('0DBC') in the UICC/terminal interface transport level ('3C'). */
    {
        const uint8_t *v = NULL;
        uint16_t vl = 0u;
        CHECK(card.proactive.len > 2u && urdos_cat_object(&card.proactive.command[2], (uint16_t)(card.proactive.len - 2u), 0x3Cu, &v, &vl) &&
              vl == 3u && v[0] == 0x03u && v[1] == 0x0Du && v[2] == 0xBCu);
    }
    /* The channel in "TCP in LISTEN state" (TS 102 223 v18.3 clause 8.56: bits 7 and 8 '01'). */
    sw = respond("830100 38024100 39020578");
    CHECK(card.scws_local->channel == 1u && card.scws_local->listening);
    /* A GET in two parts: the terminal has 30 octets, then the rest. */
    static const char get[] = "GET / HTTP/1.1\r\nHost: 127.0.0.1:3516\r\nIf-None-Match: \"FFFF\"\r\n\r\n";
    size_t glen = strlen(get);
    char hex[300];
    char objects[400];
    sw = data_available(30u);
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_RECEIVE_DATA);
    hex_of(hex, get, 30u);
    snprintf(objects, sizeof(objects), "830100 361E%s 3701%02X", hex, (unsigned)(glen - 30u));
    sw = respond(objects);
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_RECEIVE_DATA);
    hex_of(hex, &get[30], glen - 30u);
    snprintf(objects, sizeof(objects), "830100 36%02X%s 370100", (unsigned)(glen - 30u), hex);
    sw = respond(objects);
    /* The answer in SEND DATA of at most 200 octets each, the head first, then the page's body from the store. */
    static char got[1200];
    size_t got_len = 0u;
    unsigned sends = 0u;
    for (unsigned i = 0; i < 12u && fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_SEND_DATA; i++) {
        take_sent(got, &got_len, sizeof(got));
        sends++;
        sw = respond("830100 3701FF");
    }
    /* The loop ended on the command after the last SEND DATA, already fetched. */
    CHECK(strncmp(got, "HTTP/1.1 200 OK\r\n", 17u) == 0);
    CHECK(strstr(got, "Content-Length: 600\r\n") != NULL && strstr(got, "Connection: close\r\n") != NULL);
    {
        const char *body = strstr(got, "\r\n\r\n");
        CHECK(body != NULL && strlen(body + 4) == 600u && memcmp(body + 4, page, 600u) == 0);
    }
    CHECK(sends >= 4u);
    /* Then CLOSE CHANNEL back to LISTEN (qualifier '01'), and the server listens again. */
    CHECK(card.proactive.type == URDOS_CAT_CLOSE_CHANNEL && card.proactive.qualifier == 0x01u);
    sw = respond("830100");
    CHECK(card.scws_local->requests == 1u && card.scws_local->channel == 1u);
    /* A request the server cannot read: 400, and back to LISTEN. */
    sw = data_available(6u);
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_RECEIVE_DATA);
    /* A151: its Channel data length one octet longer than clause 8.54 defines, read as '02' (TS 102 223 clause 6.10.8). */
    sw = respond("830100 360478797A0D 37020200");
    CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_RECEIVE_DATA);
    sw = respond("830100 36020A0D 370100");
    got_len = 0u;
    for (unsigned i = 0; i < 4u && fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_SEND_DATA; i++) {
        take_sent(got, &got_len, sizeof(got));
        sw = respond("830100 3701FF");
    }
    CHECK(strncmp(got, "HTTP/1.1 400 Bad Request\r\n", 26u) == 0);
    CHECK(card.proactive.type == URDOS_CAT_CLOSE_CHANNEL);
    sw = respond("830100");
    /* A chunked request (RFC 2616 clause 3.6.1) is not answered before its last chunk: the first part alone leaves it waiting. */
    {
        static const char part1[] = "POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n";
        static const char part2[] = "0\r\n\r\n";
        char h1[200];
        char obj[300];
        sw = data_available((uint8_t)strlen(part1));
        CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_RECEIVE_DATA);
        hex_of(h1, part1, strlen(part1));
        snprintf(obj, sizeof(obj), "830100 36%02X%s 370100", (unsigned)strlen(part1), h1);
        CHECK_EQ_U(respond(obj), 0x9000u);
        sw = data_available((uint8_t)strlen(part2));
        CHECK(fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_RECEIVE_DATA);
        hex_of(h1, part2, strlen(part2));
        snprintf(obj, sizeof(obj), "830100 36%02X%s 370100", (unsigned)strlen(part2), h1);
        sw = respond(obj);
        got_len = 0u;
        for (unsigned i = 0; i < 4u && fetch(sw) == 0x9000u && card.proactive.type == URDOS_CAT_SEND_DATA; i++) {
            take_sent(got, &got_len, sizeof(got));
            sw = respond("830100 3701FF");
        }
        /* POST on a path no application serves: 405 (clause 14.1.3), after the whole body. */
        CHECK(strncmp(got, "HTTP/1.1 405 Method Not Allowed\r\n", 33u) == 0);
        CHECK(card.proactive.type == URDOS_CAT_CLOSE_CHANNEL);
        sw = respond("830100");
    }
    /* http=off: the channel closed for good (qualifier '00') at the next turn. */
    {
        static const char cmd[] = "cmd=set&http=off";
        static char text[300];
        int h = snprintf(text, sizeof(text), "POST /SCWS/admin HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %u\r\n\r\n%s",
                         (unsigned)strlen(cmd), cmd);
        urdos_scws_request rq;
        test_work_begins();
        CHECK(urdos_scws_card(&card, &s, &store));
        CHECK_EQ_U(urdos_scws_read_request((const uint8_t *)text, (size_t)h, &rq), URDOS_SCWS_READ_OK);
        urdos_scws_call c = { URDOS_SCWS_VIA_ADMIN, URDOS_SCWS_ISSUER, false, &rq, (const uint8_t *)text + rq.head_len, (size_t)h - rq.head_len };
        urdos_scws_response rsp = { answer, sizeof(answer), 0u, false, false, 0u, 0u };
        CHECK_EQ_U(urdos_scws_serve(&s, &c, &rsp).status, 204u);
        test_work_ends();
    }
    CHECK(fetch(run_hex("80 F2 00 0C 00")) == 0x9000u && card.proactive.type == URDOS_CAT_CLOSE_CHANNEL && card.proactive.qualifier == 0x00u);
    sw = respond("830100");
    CHECK(card.scws_local->channel == 0u && !card.scws_local->listening);
    /* No OPEN CHANNEL while http stays off. */
    CHECK_EQ_U(run_hex("80 F2 00 0C 00") & 0xFF00u, 0x9000u);
    urdos_toolkit_applications = saved;
    fresh();
}
