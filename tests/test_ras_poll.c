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
 * UrdOS tests: the periodic polling of the Remote
 * Administration Server (core/src/ras_poll.c).
 *
 * - The RAS Polling Parameters' table (urdos/ras_poll.h) against its transcription here, every refusal by its reason,
 *   and the Data Store's object as STORE DATA's TLV format and a profile's sdPersoData (DGI '0070') write it.
 * - On the scripted terminal of the SCP81 tests (tests/scp81_terminal.c) with a TLS stand-in that passes octets through:
 *   the timer (the first poll of a CAT session, the interval, legs of 24 h), the session a poll starts, the Session Retry
 *   Policy of clause 3.8.3 and the wait for the next interval once it is spent, a trigger refused, a setting changed by
 *   STORE DATA in an Administration Session and while the timer runs, two domains polling apart, a terminal with no
 *   TIMER MANAGEMENT, and no OTA counter moved by a poll.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "scp81_terminal.h"
#include "support.h"
#include "urdos/ota_counter.h"
#include "urdos/ras_poll.h"
#include "urdos/scp81.h"
#include "urdos/sd.h"
#include "urdos/toolkit.h"

void test_ras_poll(void);

/* PE-SecurityDomain-MNO-SD-5's '85' (TCA test specification v3.4 clause 6.14.10.5, as tests/test_scp81.c has it). */
#define MNO_SD_5_PARAMETERS                                                                                                   \
    "842535070200000300000239020578470A0947534D4165554943433C03021F413E05217F000001850A0650534B49443102400189778A096C"         \
    "6F63616C686F73748B582F2F73652D69642F6569642F30303633363835363030303030303030303030303030303030303030303737373B2F2F61612D69" \
    "642F6169642F413030303030303031382F34333444303830393041304230433030303030308C102F67736D612F61646D696E6167656E74"
#define PSK "F0C0FAAC0EF1364A3E5EB4229CF797A3752CD0C8277844576B3E05D505A03F21"
#define RAS_HEAD_200 "HTTP/1.1 200 OK\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n"
#define RAS_END "HTTP/1.1 204 No Content\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n\r\n"
#define RAM_TYPE "Content-Type: application/vnd.globalplatform.card-content-mgt;version=1.0\r\n"

/* ---- the store of the session's parameters: MNO-SD-5's '85' for the domains given, its PSK for KVN '40' ---- */

static struct {
    uint16_t len;
    uint8_t value[URDOS_SCP81_STORED_MAX];
    bool given[URDOS_SD_MAX];
} params;

static bool p_parameters(const urdos_card *c, uint8_t domain, uint8_t tag, uint8_t *buf, uint16_t cap, uint16_t *len)
{
    (void)c;
    if (tag != 0x85u || domain >= URDOS_SD_MAX || !params.given[domain] || params.len > cap) {
        return false;
    }
    memcpy(buf, params.value, params.len);
    *len = params.len;
    return true;
}

static bool p_key(const urdos_card *c, uint8_t domain, uint8_t kvn, uint8_t kid, uint8_t *type, uint8_t *buf, uint8_t cap, uint8_t *len)
{
    (void)c;
    (void)domain;
    if (kvn != 0x40u || kid != 0x01u || cap < 32u) {
        return false;
    }
    *type = 0x85u;
    *len = (uint8_t)hex_bytes(PSK, buf, cap);
    return true;
}

static bool p_options(const urdos_card *c, uint8_t domain, uint8_t *i)
{
    (void)c;
    (void)domain;
    *i = 0x04u;
    return true;
}

static const urdos_scp81_store poll_store = { p_parameters, p_key, p_options };

/* MNO-SD-5's '85' with `extra` TLVs after it (a Session Retry Policy, for one). */
static void give_parameters(const char *extra)
{
    char text[1200];

    (void)snprintf(text, sizeof(text), "%s %s", MNO_SD_5_PARAMETERS, extra);
    params.len = (uint16_t)hex_bytes(text, params.value, sizeof(params.value));
}

/* ---- the TLS stand-in: octets pass through ---- */

static struct {
    bool open;
    bool closing;
    bool closed;
    uint8_t out[2048];
    size_t out_len;
    uint8_t in[2048];
    size_t in_len;
} plain;

static bool plain_begin(urdos_tls *tls, const urdos_scp81_psk *psk, const urdos_tls_hooks *hooks)
{
    (void)tls;
    (void)psk;
    (void)hooks;
    memset(&plain, 0, sizeof(plain));
    plain.open = true;
    return true;
}

static urdos_tls_state plain_step(urdos_tls *tls)
{
    (void)tls;
    if (plain.out_len != 0u) {
        return URDOS_TLS_WANT_OUTPUT;
    }
    if (plain.closing) {
        plain.closed = true;
        plain.open = false;
    }
    return plain.closed ? URDOS_TLS_CLOSED : (plain.open ? URDOS_TLS_OPEN : URDOS_TLS_FAILED);
}

static size_t plain_put_input(urdos_tls *tls, const uint8_t *in, size_t len)
{
    (void)tls;
    if (len > sizeof(plain.in) - plain.in_len) {
        len = sizeof(plain.in) - plain.in_len;
    }
    memcpy(&plain.in[plain.in_len], in, len);
    plain.in_len += len;
    return len;
}

static size_t plain_take_output(urdos_tls *tls, uint8_t *buf, size_t cap)
{
    size_t n = (plain.out_len < cap) ? plain.out_len : cap;

    (void)tls;
    memcpy(buf, plain.out, n);
    memmove(plain.out, &plain.out[n], plain.out_len - n);
    plain.out_len -= n;
    return n;
}

static size_t plain_write(urdos_tls *tls, const uint8_t *data, size_t len)
{
    (void)tls;
    if (!plain.open || plain.out_len != 0u) {
        return 0u;
    }
    if (len > 1024u) {
        len = 1024u;
    }
    memcpy(plain.out, data, len);
    plain.out_len = len;
    return len;
}

static size_t plain_read(urdos_tls *tls, uint8_t *data, size_t cap)
{
    size_t n = (plain.in_len < cap) ? plain.in_len : cap;

    (void)tls;
    memcpy(data, plain.in, n);
    memmove(plain.in, &plain.in[n], plain.in_len - n);
    plain.in_len -= n;
    return n;
}

static void plain_close(urdos_tls *tls)
{
    (void)tls;
    plain.closing = true;
}

static urdos_tls_reason plain_why(const urdos_tls *tls, uint8_t *alert, uint16_t *rule)
{
    (void)tls;
    (void)alert;
    (void)rule;
    return URDOS_TLS_REASON_PROTOCOL;
}

static uint16_t plain_suite(const urdos_tls *tls)
{
    (void)tls;
    return 0x00AEu;
}

static void plain_end(urdos_tls *tls)
{
    (void)tls;
    plain.open = false;
}

static const urdos_scp81_tls_ops plain_ops = {
    plain_begin, plain_step, plain_put_input, plain_take_output, plain_write, plain_read, plain_close, plain_why, plain_suite, plain_end,
};

/* ---- the RAS: each request answered from a program, else "204 No Content" (the session's end); the domains it saw ---- */

#define POLL_LOG 32u
static struct {
    uint8_t req[4096];
    size_t req_len;
    unsigned requests;
    const char *program[4];
    size_t program_len[4];
    unsigned programmed;
    char second[1600];   /* the second request, as text */
    uint8_t domains[POLL_LOG];
    unsigned opened;
} ras;

static size_t whole(const uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0u; i + 3u < len; i++) {
        if (memcmp(&data[i], "\r\n\r\n", 4u) == 0) {
            unsigned body = 0u;
            size_t j;

            for (j = 0u; j + 16u < i; j++) {
                if (memcmp(&data[j], "Content-Length: ", 16u) == 0) {
                    const char *cl = (const char *)&data[j + 16u];

                    while (*cl >= '0' && *cl <= '9' && body < 100000u) {
                        body = body * 10u + (unsigned)(*cl - '0');
                        cl++;
                    }
                    break;
                }
            }
            return (i + 4u + body <= len) ? i + 4u + body : 0u;
        }
    }
    return 0u;
}

static size_t ras_exchange(void *ctx, bool udp, const uint8_t *sent, size_t len, uint8_t *reply, size_t cap)
{
    size_t w;
    const char *answer;
    size_t n;

    (void)ctx;
    if (udp || len > sizeof(ras.req) - ras.req_len) {
        return 0u;
    }
    memcpy(&ras.req[ras.req_len], sent, len);
    ras.req_len += len;
    w = whole(ras.req, ras.req_len);
    if (w == 0u) {
        return 0u;
    }
    if (ras.requests == 1u) {
        size_t keep = (w < sizeof(ras.second) - 1u) ? w : sizeof(ras.second) - 1u;

        memcpy(ras.second, ras.req, keep);
        ras.second[keep] = '\0';
    }
    memmove(ras.req, &ras.req[w], ras.req_len - w);
    ras.req_len -= w;
    answer = (ras.requests < ras.programmed) ? ras.program[ras.requests] : RAS_END;
    n = (ras.requests < ras.programmed) ? ras.program_len[ras.requests] : strlen(RAS_END);
    ras.requests++;
    if (n > cap) {
        return 0u;
    }
    memcpy(reply, answer, n);
    return n;
}

static bool ras_opened(void *ctx, bool udp, const uint8_t *address, uint8_t address_len, uint16_t port)
{
    (void)ctx;
    (void)address;
    (void)address_len;
    (void)port;
    if (!udp) {
        ras.req_len = 0u;
        if (ras.opened < POLL_LOG) {
            ras.domains[ras.opened] = card.scp81.p.domain;
        }
        ras.opened++;
    }
    return true;
}

static const urdos_toolkit_application *const with_scp81[] = { &urdos_scp81_application, NULL };

/* The card with its domains, the session's store and TLS, the terminal: no TERMINAL PROFILE yet when `profile` is false. */
static void poll_fresh(bool profile)
{
    fresh_with(TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS | TEST_IMAGE_SD_PERSO);
    memset(&params, 0, sizeof(params));
    give_parameters("");
    params.given[0] = true;
    memset(&ras, 0, sizeof(ras));
    urdos_scp81_stored = &poll_store;
    urdos_scp81_tls = &plain_ops;
    urdos_toolkit_applications = with_scp81;
    memset(&srig, 0, sizeof(srig));
    srig.exchange = ras_exchange;
    srig.opened = ras_opened;
    if (profile) {
        scp81_rig_reset();
    }
}

/* A domain's RAS Polling Parameters written as STORE DATA's TLV format writes them (urdos_sd_store_tlvs): the result. */
static urdos_sd_store_result put_setting(uint8_t domain, const char *hex)
{
    uint8_t data[300];
    size_t n = hex_bytes(hex, data, sizeof(data));
    urdos_sd_store_result r;

    test_work_begins();
    r = urdos_sd_store_tlvs(card.fs, domain, data, n);
    test_work_ends();
    return r;
}

static const urdos_ras_poll *poll(void)
{
    return &card.scp81.poll;
}

static bool session_idle(void)
{
    return card.scp81.step == URDOS_SCP81_IDLE && card.proactive.state == URDOS_PROACTIVE_IDLE && !card.scp81.queued;
}

/* The rig until `n` channels were opened to a RAS (bounded). */
static bool opened_n(unsigned n)
{
    unsigned i;

    for (i = 0u; i < 4000u && ras.opened < n; i++) {
        scp81_rig_step();
    }
    return ras.opened >= n;
}

/* Whether a domain is on and counting (a timer is owed for it). */
static bool any_counting(void)
{
    unsigned i;

    for (i = 0u; i < URDOS_RAS_POLL_DOMAINS; i++) {
        if ((poll()->d[i].flags & (URDOS_RAS_POLL_F_ON | URDOS_RAS_POLL_F_DUE)) == URDOS_RAS_POLL_F_ON) {
            return true;
        }
    }
    return false;
}

/* The rig until no session runs and the poll's timer runs again, or none is owed (bounded). */
static bool settle(void)
{
    unsigned i;

    for (i = 0u; i < 2000u; i++) {
        if (session_idle() && !poll()->out && poll()->running == 0u && !poll()->scan &&
            (poll()->step != URDOS_RAS_POLL_IDLE || !any_counting())) {
            return true;
        }
        scp81_rig_step();
    }
    return false;
}

/* The rig until the next timer expiry has come and its poll is over (bounded). */
static bool next_round(void)
{
    unsigned e = srig.expiries;
    unsigned i;

    for (i = 0u; i < 2000u && srig.expiries == e; i++) {
        scp81_rig_step();
    }
    return srig.expiries != e && settle();
}

/* ---- the table ---- */

typedef struct {
    uint8_t tag;
    uint8_t size;
    uint8_t presence;
} row;

/* The rows as this file reads the design of urdos/ras_poll.h, transcribed a second time. */
static const row expected[] = {
    { 0x80u, 1u, URDOS_RAS_POLL_MANDATORY },
    { 0x81u, 0u, URDOS_RAS_POLL_OPTIONAL },
    { 0x82u, 4u, URDOS_RAS_POLL_CONDITIONAL },
};

static void test_ras_poll_table(void)
{
    static const row built[] = {
#define URDOS_RAS_POLL_ROW(tag, name, size, presence) { (tag), (size), (presence) },
        URDOS_RAS_POLL_TABLE(URDOS_RAS_POLL_ROW)
#undef URDOS_RAS_POLL_ROW
    };
    static const struct {
        const char *hex;
        urdos_ras_poll_result result;
    } cases[] = {
        { "800101 820400000E10", URDOS_RAS_POLL_OK },
        { "820400000E10 800101", URDOS_RAS_POLL_OK },
        { "800100", URDOS_RAS_POLL_OK },
        { "800100 820400000E10", URDOS_RAS_POLL_OK },
        { "800101 820400000E10 8100", URDOS_RAS_POLL_OK },
        /* The trigger's own rows: '83' with '84' (Table 3-5's objects), 'B3' with a RAS FQDN. */
        { "800101 82040000003C 8109 8307 86 05 0001 250300", URDOS_RAS_POLL_BAD_TRIGGER },
        { "800101 82040000003C 810B 8309 86 07 0001 2503000050", URDOS_RAS_POLL_OK },
        { "800101 82040000003C 8108 B306 D604 0378797A", URDOS_RAS_POLL_OK },
        { "800101 82040000003C 8106 8502 0102 A500", URDOS_RAS_POLL_BAD_TRIGGER },
        { "800101 82040000003C 8303 860100", URDOS_RAS_POLL_UNKNOWN_TAG },
        { "", URDOS_RAS_POLL_NO_STATE },
        { "820400000E10", URDOS_RAS_POLL_NO_STATE },
        { "8001", URDOS_RAS_POLL_MALFORMED },
        { "800101 82", URDOS_RAS_POLL_MALFORMED },
        { "800101 8281", URDOS_RAS_POLL_MALFORMED },
        { "800101 828104000000FF", URDOS_RAS_POLL_MALFORMED },
        { "9F500101", URDOS_RAS_POLL_MALFORMED },
        { "9F0100", URDOS_RAS_POLL_MALFORMED },
        { "800101 830100", URDOS_RAS_POLL_UNKNOWN_TAG },
        { "800101 800101 820400000E10", URDOS_RAS_POLL_TWICE },
        { "800101 820400000E10 820400000E10", URDOS_RAS_POLL_TWICE },
        { "800101 8100 8100 820400000E10", URDOS_RAS_POLL_TWICE },
        { "80020001 820400000E10", URDOS_RAS_POLL_WRONG_LENGTH },
        { "800101 8203000E10", URDOS_RAS_POLL_WRONG_LENGTH },
        { "800102 820400000E10", URDOS_RAS_POLL_BAD_STATE },
        { "8001FF", URDOS_RAS_POLL_BAD_STATE },
        { "800101", URDOS_RAS_POLL_NO_INTERVAL },
        { "800101 82040000003B", URDOS_RAS_POLL_SHORT_INTERVAL },
        { "800100 820400000000", URDOS_RAS_POLL_SHORT_INTERVAL },
        { "800101 82040000003C", URDOS_RAS_POLL_OK },
        { "800101 82040000003C 8101 00", URDOS_RAS_POLL_BAD_TRIGGER },
        { "800101 82040000003C 8103 830100", URDOS_RAS_POLL_BAD_TRIGGER },
        { "800101 82040000003C 8102 9900", URDOS_RAS_POLL_BAD_TRIGGER },
    };
    unsigned i;

    CHECK_EQ_U(sizeof(built) / sizeof(built[0]), sizeof(expected) / sizeof(expected[0]));
    for (i = 0u; i < sizeof(built) / sizeof(built[0]) && i < sizeof(expected) / sizeof(expected[0]); i++) {
        CHECK_EQ_U(built[i].tag, expected[i].tag);
        CHECK_EQ_U(built[i].size, expected[i].size);
        CHECK_EQ_U(built[i].presence, expected[i].presence);
    }
    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t v[64];
        size_t n = hex_bytes(cases[i].hex, v, sizeof(v));
        unsigned got = (unsigned)urdos_ras_poll_check(v, (uint16_t)n);

        if (got != (unsigned)cases[i].result) {
            printf("  ras poll case %u (%s): %u, not %u\n", i, cases[i].hex, got, (unsigned)cases[i].result);
        }
        CHECK_EQ_U(got, (unsigned)cases[i].result);
    }
    /* The trigger's form alone (urdos_scp81_check_trigger): what urdos_scp81_params_of refuses first, before any domain. */
    CHECK_EQ_U(urdos_scp81_check_trigger((const uint8_t *)"\x81\x00", 2u), URDOS_SCP81_TAKEN);
    CHECK_EQ_U(urdos_scp81_check_trigger((const uint8_t *)"\x81\x00\x00", 3u), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_check_trigger((const uint8_t *)"\x82\x00", 2u), URDOS_SCP81_MALFORMED);
    CHECK_EQ_U(urdos_scp81_check_trigger((const uint8_t *)"\x81\x06\x83\x04\x85\x00\xA5\x00", 8u), URDOS_SCP81_BOTH_SECURITY);
    CHECK_EQ_U(urdos_scp81_check_trigger(NULL, 0u), URDOS_SCP81_MALFORMED);
}

/* The object in the Data Store: STORE DATA's TLV format, a profile's DGI '0070', replaced whole, removed by length 0. */
static void test_ras_poll_store(void)
{
    uint8_t v[64];
    size_t n = 0u;
    uint8_t dgi[64];
    size_t d;

    poll_fresh(false);
    CHECK_EQ_U(put_setting(0u, "FF5009 800101 820400000E10"), URDOS_SD_STORE_OK);
    CHECK(urdos_sd_store_get(card.fs, 0u, URDOS_RAS_POLL_TAG, v, sizeof(v), &n) && n == 9u && v[2] == 0x01u);
    /* Every refusal is '6A 80' (MALFORMED), and the object stays as it was. */
    CHECK_EQ_U(put_setting(0u, "FF5003 800102"), URDOS_SD_STORE_MALFORMED);
    CHECK_EQ_U(put_setting(0u, "FF5003 800101"), URDOS_SD_STORE_MALFORMED);
    CHECK_EQ_U(put_setting(0u, "FF5009 800101 82040000001E"), URDOS_SD_STORE_MALFORMED);
    CHECK(urdos_sd_store_get(card.fs, 0u, URDOS_RAS_POLL_TAG, v, sizeof(v), &n) && n == 9u && v[8] == 0x10u);
    /* A longer value replaces it (a recorded maximum does not bind it), with the server's parameters. */
    CHECK_EQ_U(put_setting(0u, "FF5016 800101 820400015180 810B 8309 86 07 0002 2503000050"), URDOS_SD_STORE_OK);
    CHECK(urdos_sd_store_get(card.fs, 0u, URDOS_RAS_POLL_TAG, v, sizeof(v), &n) && n == 22u);
    /* Off, and gone. */
    CHECK_EQ_U(put_setting(0u, "FF5003 800100"), URDOS_SD_STORE_OK);
    CHECK(urdos_sd_store_get(card.fs, 0u, URDOS_RAS_POLL_TAG, v, sizeof(v), &n) && n == 3u);
    CHECK_EQ_U(put_setting(0u, "FF5000"), URDOS_SD_STORE_OK);
    CHECK(!urdos_sd_store_get(card.fs, 0u, URDOS_RAS_POLL_TAG, v, sizeof(v), &n));
    /* A supplementary domain's store (room 136) takes it too. */
    CHECK_EQ_U(put_setting(1u, "FF5009 800101 820400001518"), URDOS_SD_STORE_OK);
    /* A profile's sdPersoData: DGI '0070' (TCA v3.4.1 clause 8.6.4), one STORE DATA in DGI format (urdos_sd_store_dgis). */
    d = hex_bytes("0070 0C FF5009 800101 8204 00001C20", dgi, sizeof(dgi));
    test_work_begins();
    CHECK_EQ_U(urdos_sd_store_dgis(card.fs, 2u, dgi, d), URDOS_SD_STORE_OK);
    test_work_ends();
    d = hex_bytes("0070 07 FF5004 80020101", dgi, sizeof(dgi));
    test_work_begins();
    CHECK(urdos_sd_store_dgis(card.fs, 2u, dgi, d) != URDOS_SD_STORE_OK);
    test_work_ends();
    CHECK(urdos_sd_store_get(card.fs, 2u, URDOS_RAS_POLL_TAG, v, sizeof(v), &n) && n == 9u);
}

/* The timer: the first poll of a CAT session, its session, the interval, legs of at most 24 h, and the counters left alone. */
static void test_ras_poll_timer(void)
{
    static const urdos_ota_counter_ref ref = { URDOS_OTA_HOLDER_PROFILE, 0u, { 0xB2u, 0x01u, 0x00u }, 0x02u };
    uint8_t before[URDOS_OTA_COUNTER];
    uint8_t after[URDOS_OTA_COUNTER];
    bool had;

    poll_fresh(false);
    CHECK_EQ_U(put_setting(0u, "FF5009 800101 820400000E10"), URDOS_SD_STORE_OK);
    had = urdos_ota_counter_read(&card, &ref, before);
    scp81_rig_reset();
    /* No session at once: the timer first, URDOS_RAS_POLL_FIRST_SECONDS. */
    scp81_rig_step();
    CHECK_EQ_U(card.scp81.sessions, 0u);
    CHECK(opened_n(1u));
    CHECK_EQ_U(srig.timer_starts[URDOS_RAS_POLL_TIMER], 1u);
    CHECK_EQ_U(card.scp81.sessions, 1u);
    CHECK_EQ_U(ras.domains[0], 0u);
    CHECK(settle());
    CHECK_EQ_U(card.scp81.ended, URDOS_SCP81_END_DONE);
    CHECK_EQ_U(poll()->d[0].polls, 1u);
    CHECK_EQ_U(poll()->d[0].last, URDOS_SCP81_END_DONE);
    /* The interval from the session's end. */
    CHECK_EQ_U(srig.timer_starts[URDOS_RAS_POLL_TIMER], 2u);
    CHECK_EQ_U(srig.timer_value[URDOS_RAS_POLL_TIMER], 3600u);
    CHECK(opened_n(2u));
    CHECK(settle());
    CHECK_EQ_U(poll()->d[0].polls, 2u);
    CHECK_EQ_U(card.scp81.sessions, 2u);
    /* A poll's session sends no secured packet: the domain's OTA counter at its TAR is as it was. */
    CHECK(had);
    CHECK(urdos_ota_counter_read(&card, &ref, after) && memcmp(before, after, sizeof(before)) == 0);
    /* An interval longer than a timer runs: legs of 24 h, then the rest; no poll before the whole interval. */
    poll_fresh(false);
    CHECK_EQ_U(put_setting(0u, "FF5009 800101 8204000186A0"), URDOS_SD_STORE_OK);
    scp81_rig_reset();
    CHECK(opened_n(1u));
    CHECK(settle());
    CHECK_EQ_U(srig.timer_value[URDOS_RAS_POLL_TIMER], URDOS_RAS_POLL_LEG_MAX);
    {
        unsigned i;

        for (i = 0u; i < 400u && srig.timer_starts[URDOS_RAS_POLL_TIMER] < 3u; i++) {
            scp81_rig_step();
        }
    }
    CHECK_EQ_U(srig.timer_value[URDOS_RAS_POLL_TIMER], 100000u - URDOS_RAS_POLL_LEG_MAX);
    CHECK_EQ_U(ras.opened, 1u);
    CHECK(opened_n(2u));
    CHECK_EQ_U(srig.timer_starts[URDOS_RAS_POLL_TIMER], 3u);
    /* A card reset: the schedule is gone with the session's RAM; the next TERMINAL PROFILE starts it again. */
    urdos_scp81_clear(&card);
    CHECK_EQ_U(poll()->d[0].flags, 0u);
    CHECK_EQ_U(poll()->running, 0u);
    /* Off: nothing polls, no timer runs. */
    poll_fresh(false);
    CHECK_EQ_U(put_setting(0u, "FF5009 800100 820400000E10"), URDOS_SD_STORE_OK);
    scp81_rig_reset();
    (void)scp81_rig_run(200u, NULL);
    CHECK_EQ_U(srig.timer_starts[URDOS_RAS_POLL_TIMER], 0u);
    CHECK_EQ_U(ras.opened, 0u);
    /* Nothing set (the reference image): no command of the poll at all. */
    poll_fresh(true);
    (void)scp81_rig_run(200u, NULL);
    CHECK_EQ_U(srig.timer_starts[URDOS_RAS_POLL_TIMER], 0u);
    CHECK_EQ_U(srig.of_type[0x27u], 0u);
    /* A terminal whose profile has no TIMER EXPIRATION (byte 1 bit 6): no timer, no poll, until the next profile. */
    poll_fresh(false);
    CHECK_EQ_U(put_setting(0u, "FF5009 800101 820400000E10"), URDOS_SD_STORE_OK);
    {
        char text[200];

        test_profile_with(text, sizeof(text), 1u, 0x20u, 0x00u);
        CHECK_EQ_U(run_profile(text), 0x9000u);
    }
    (void)scp81_rig_run(100u, NULL);
    CHECK_EQ_U(poll()->step, URDOS_RAS_POLL_UNABLE);
    CHECK_EQ_U(srig.timer_starts[URDOS_RAS_POLL_TIMER], 0u);
    CHECK_EQ_U(ras.opened, 0u);
    scp81_rig_reset();
    CHECK(opened_n(1u));
}

/* A failed session: the Session Retry Policy of clause 3.8.3, then the next interval; a trigger refused waits one too. */
static void test_ras_poll_retry(void)
{
    poll_fresh(false);
    /* Session retry 1 after 5 s (Table 3-7); every OPEN CHANNEL refused. */
    give_parameters("86 07 0001 25030000 50");
    CHECK_EQ_U(put_setting(0u, "FF5009 800101 820400000E10"), URDOS_SD_STORE_OK);
    srig.refuse_opens = 1000u;
    scp81_rig_reset();
    srig.refuse_opens = 1000u;
    CHECK(next_round());
    CHECK_EQ_U(card.scp81.ended, URDOS_SCP81_END_RETRIES);
    CHECK_EQ_U(srig.opens, 2u);
    CHECK_EQ_U(srig.timer_starts[URDOS_SCP81_TIMER_RETRY], 1u);
    CHECK_EQ_U(srig.timer_value[URDOS_SCP81_TIMER_RETRY], 5u);
    CHECK_EQ_U(poll()->d[0].last, URDOS_SCP81_END_RETRIES);
    /* Spent: the whole interval, then the next poll, with its own retries again. */
    CHECK_EQ_U(srig.timer_value[URDOS_RAS_POLL_TIMER], 3600u);
    {
        unsigned i;

        for (i = 0u; i < 2000u && srig.opens < 4u; i++) {
            scp81_rig_step();
        }
    }
    CHECK(settle());
    CHECK_EQ_U(srig.opens, 4u);
    CHECK_EQ_U(poll()->d[0].polls, 2u);
    CHECK_EQ_U(srig.timer_value[URDOS_RAS_POLL_TIMER], 3600u);
    /* A trigger the completion refuses (no '85' anywhere: clause 3.12 "shall be rejected"): no session, the next interval. */
    poll_fresh(false);
    params.given[0] = false;
    CHECK_EQ_U(put_setting(0u, "FF5009 800101 820400000E10"), URDOS_SD_STORE_OK);
    scp81_rig_reset();
    CHECK(next_round());
    CHECK_EQ_U(card.scp81.sessions, 0u);
    CHECK_EQ_U(poll()->d[0].polls, 0u);
    CHECK_EQ_U(poll()->d[0].last, 0x80u | URDOS_SCP81_MISSING);
    CHECK((poll()->d[0].flags & URDOS_RAS_POLL_F_REFUSED) != 0u);
    CHECK_EQ_U(srig.timer_value[URDOS_RAS_POLL_TIMER], 3600u);
    /* The object's own '81' is the trigger: its Session Retry Policy (2 retries) over the domain's (none). */
    poll_fresh(false);
    CHECK_EQ_U(put_setting(0u, "FF5016 800101 820400000E10 810B 8309 86 07 0002 2503000010"), URDOS_SD_STORE_OK);
    scp81_rig_reset();
    srig.refuse_opens = 1000u;
    CHECK(next_round());
    CHECK_EQ_U(srig.opens, 3u);
    CHECK_EQ_U(srig.timer_value[URDOS_SCP81_TIMER_RETRY], 1u);
}

/* Two domains, each its own interval: polled apart, one held while the other's session runs. */
static void test_ras_poll_two(void)
{
    static const uint8_t order[] = { 0u, 1u, 0u, 1u, 0u };
    static const uint32_t timers[] = { 30u, 3600u, 3600u, 1800u };
    uint32_t seen[8];
    unsigned starts = 0u;
    unsigned i;

    poll_fresh(false);
    params.given[1] = true;
    CHECK_EQ_U(put_setting(0u, "FF5009 800101 820400000E10"), URDOS_SD_STORE_OK);
    /* Domain 1 as a profile's sdPersoData sets it: DGI '0070' in one STORE DATA of DGI format (urdos_sd_store_dgis). */
    {
        uint8_t dgi[32];
        size_t d = hex_bytes("0070 0C FF5009 800101 8204 00001518", dgi, sizeof(dgi));

        test_work_begins();
        CHECK_EQ_U(urdos_sd_store_dgis(card.fs, 1u, dgi, d), URDOS_SD_STORE_OK);
        test_work_ends();
    }
    scp81_rig_reset();
    memset(seen, 0, sizeof(seen));
    for (i = 0u; i < 6000u && ras.opened < sizeof(order); i++) {
        if (srig.timer_starts[URDOS_RAS_POLL_TIMER] != starts && starts < 8u) {
            seen[starts] = srig.timer_value[URDOS_RAS_POLL_TIMER];
            starts = srig.timer_starts[URDOS_RAS_POLL_TIMER];
        }
        scp81_rig_step();
    }
    CHECK_EQ_U(ras.opened, sizeof(order));
    for (i = 0u; i < sizeof(order) && i < ras.opened; i++) {
        CHECK_EQ_U(ras.domains[i], order[i]);
    }
    for (i = 0u; i < sizeof(timers) / sizeof(timers[0]); i++) {
        CHECK_EQ_U(seen[i], timers[i]);
    }
    CHECK_EQ_U(poll()->d[0].polls + poll()->d[1].polls, (unsigned)sizeof(order));
}

/* The setting changed while the card runs: by STORE DATA in an Administration Session, and while the timer runs. */
static void test_ras_poll_store_data(void)
{
    /* STORE DATA (P1 '90': last block, BER-TLV) of 'FF50' to the triggered domain, the MNO-SD. */
    static const char program_0[] = RAS_HEAD_200 "X-Admin-Next-URI: /2\r\n" RAM_TYPE "Content-Length: 21\r\n\r\n"
                                    "\xAA\x13\x22\x11\x80\xE2\x90\x00\x0C\xFF\x50\x09\x80\x01\x01\x82\x04\x00\x00\x0E\x10";
    static const char *const program[] = { program_0 };
    unsigned tm;

    poll_fresh(true);
    ras.program[0] = program[0];
    ras.program_len[0] = sizeof(program_0) - 1u;
    ras.programmed = 1u;
    CHECK_EQ_U(urdos_scp81_trigger(&card, 0u, (const uint8_t *)"\x81\x00", 2u), URDOS_SCP81_TAKEN);
    CHECK(settle());
    CHECK_EQ_U(ras.requests, 2u);
    /* The response string: 'AB' L '80 01 01' '23 02 90 00' (TS 102 226 v19 clause 5.2.2): the STORE DATA was taken. */
    {
        const char *body = strstr(ras.second, "\r\n\r\n");

        CHECK(body != NULL && memcmp(body + 4, "\xAB\x07\x80\x01\x01\x23\x02\x90\x00", 9u) == 0);
    }
    CHECK((poll()->d[0].flags & URDOS_RAS_POLL_F_ON) != 0u);
    /* Turned on by STORE DATA: a whole interval from now, not the first poll's 30 s. */
    CHECK_EQ_U(srig.timer_value[URDOS_RAS_POLL_TIMER], 3600u);
    CHECK(opened_n(2u));
    CHECK_EQ_U(poll()->d[0].polls, 1u);
    CHECK(settle());
    /* While the timer runs: a second domain on. The timer is deactivated (its remaining value read) and started anew. */
    tm = srig.of_type[0x27u];
    params.given[1] = true;
    CHECK_EQ_U(put_setting(1u, "FF5009 800101 820400000E00"), URDOS_SD_STORE_OK);
    urdos_ras_poll_changed(&card);
    CHECK(settle());
    CHECK_EQ_U(srig.of_type[0x27u], tm + 2u);
    CHECK_EQ_U(srig.timer_value[URDOS_RAS_POLL_TIMER], 3584u);
    CHECK(opened_n(3u));
    CHECK_EQ_U(ras.domains[2], 1u);
    /* Its interval changed: a whole new interval from now (the timer deactivated and started anew). */
    CHECK(settle());
    tm = srig.of_type[0x27u];
    CHECK_EQ_U(put_setting(1u, "FF5009 800101 820400001C20"), URDOS_SD_STORE_OK);
    urdos_ras_poll_changed(&card);
    CHECK(settle());
    CHECK_EQ_U(poll()->d[1].interval, 7200u);
    CHECK_EQ_U(srig.of_type[0x27u], tm + 2u);
    /* Turned off: the timer of the other domain alone. */
    CHECK(settle());
    CHECK_EQ_U(put_setting(1u, "FF5003 800100"), URDOS_SD_STORE_OK);
    urdos_ras_poll_changed(&card);
    CHECK(settle());
    CHECK_EQ_U(poll()->d[1].flags, 0u);
    CHECK(opened_n(4u));
    CHECK_EQ_U(ras.domains[3], 0u);
}

/* The schedule's arithmetic on a state set by hand: an expiry, a deactivation's remaining value, the answers refused. */
static void test_ras_poll_schedule(void)
{
    urdos_ras_poll *p = &card.scp81.poll;
    urdos_proactive_outcome *o = &card.proactive.outcome;
    /* TERMINAL RESPONSE objects: Timer identifier URDOS_RAS_POLL_TIMER
     * ('05'), Timer value 00:00:40 (semi-octets, low digit first: '04'). */
    static const uint8_t forty[] = { 0xA4u, 0x01u, URDOS_RAS_POLL_TIMER, 0xA5u, 0x03u, 0x00u, 0x00u, 0x04u };
    static const uint8_t late[] = { 0xA4u, 0x01u, URDOS_RAS_POLL_TIMER, 0xA5u, 0x03u, 0x00u, 0x02u, 0x00u };

    poll_fresh(true);
    /* An expiry: the seconds the timer was started with, from every domain counting; a fresh one, a due one, untouched. */
    p->step = URDOS_RAS_POLL_ARMED;
    p->armed = 100u;
    p->d[0].flags = URDOS_RAS_POLL_F_ON;
    p->d[0].left = 100u;
    p->d[1].flags = URDOS_RAS_POLL_F_ON | URDOS_RAS_POLL_F_FRESH;
    p->d[1].left = 50u;
    p->d[2].flags = URDOS_RAS_POLL_F_ON;
    p->d[2].left = 300u;
    p->d[3].flags = URDOS_RAS_POLL_F_ON | URDOS_RAS_POLL_F_DUE;
    p->d[3].left = 0u;
    p->d[4].flags = URDOS_RAS_POLL_F_ON;
    p->d[4].left = 70u;
    p->running = 5u;
    urdos_ras_poll_expired(&card);
    CHECK_EQ_U(p->step, URDOS_RAS_POLL_IDLE);
    CHECK_EQ_U(p->d[0].flags, URDOS_RAS_POLL_F_ON | URDOS_RAS_POLL_F_DUE);
    CHECK_EQ_U(p->d[1].flags, URDOS_RAS_POLL_F_ON);
    CHECK_EQ_U(p->d[1].left, 50u);
    CHECK_EQ_U(p->d[2].left, 200u);
    CHECK_EQ_U(p->d[3].flags, URDOS_RAS_POLL_F_ON | URDOS_RAS_POLL_F_DUE);
    /* The running domain's (index 4) interval does not count while its session runs. */
    CHECK_EQ_U(p->d[4].left, 70u);
    /* An expiry while the deactivation is owed counts as well; one while no timer runs counts nothing. */
    p->step = URDOS_RAS_POLL_STOP;
    p->armed = 50u;
    urdos_ras_poll_expired(&card);
    CHECK_EQ_U(p->d[1].flags, URDOS_RAS_POLL_F_ON | URDOS_RAS_POLL_F_DUE);
    CHECK_EQ_U(p->d[2].left, 150u);
    CHECK_EQ_U(p->step, URDOS_RAS_POLL_IDLE);
    p->armed = 50u;
    urdos_ras_poll_expired(&card);
    CHECK_EQ_U(p->d[2].left, 150u);
    /* The deactivation's TERMINAL RESPONSE: 40 s remained of 100, so 60 ran. */
    memset(o, 0, sizeof(*o));
    o->kind = URDOS_OUTCOME_ANSWERED;
    o->has_result = true;
    o->general = 0x00u;
    p->running = 0u;
    p->step = URDOS_RAS_POLL_STOP;
    p->armed = 100u;
    p->out = true;
    CHECK(urdos_ras_poll_outcome(&card, forty, (uint16_t)sizeof(forty)));
    CHECK_EQ_U(p->d[2].left, 90u);
    CHECK_EQ_U(p->step, URDOS_RAS_POLL_IDLE);
    CHECK(!p->out);
    /* Not the poll's command: not taken. */
    CHECK(!urdos_ras_poll_outcome(&card, forty, (uint16_t)sizeof(forty)));
    /*
     * A151: a Timer value one octet longer than clause 8.38 defines is read to its three
     * octets (TS 102 223 v18.3 clause 6.10.8): 40 s remained of 100 again, 60 more ran.
     */
    {
        static const uint8_t longer[] = { 0xA4u, 0x01u, URDOS_RAS_POLL_TIMER, 0xA5u, 0x04u, 0x00u, 0x00u, 0x04u, 0x99u };

        p->step = URDOS_RAS_POLL_STOP;
        p->armed = 100u;
        p->out = true;
        p->d[2].left = 150u;
        CHECK(urdos_ras_poll_outcome(&card, longer, (uint16_t)sizeof(longer)));
        CHECK_EQ_U(p->d[2].left, 90u);
    }
    /* A remaining value larger than the timer was started with (2 minutes of 100 s): nothing counted. */
    p->step = URDOS_RAS_POLL_STOP;
    p->armed = 100u;
    p->out = true;
    CHECK(urdos_ras_poll_outcome(&card, late, (uint16_t)sizeof(late)));
    CHECK_EQ_U(p->d[2].left, 90u);
    /* None given ("action in contradiction with the current timer state" too): nothing counted. */
    p->step = URDOS_RAS_POLL_STOP;
    p->armed = 100u;
    p->out = true;
    o->general = 0x24u;
    CHECK(urdos_ras_poll_outcome(&card, forty, (uint16_t)sizeof(forty)));
    CHECK_EQ_U(p->d[2].left, 90u);
    /* A start the terminal did not perform: no timer in this CAT session. */
    p->step = URDOS_RAS_POLL_ARM;
    p->out = true;
    CHECK(urdos_ras_poll_outcome(&card, NULL, 0u));
    CHECK_EQ_U(p->step, URDOS_RAS_POLL_UNABLE);
    o->general = 0x00u;
    p->step = URDOS_RAS_POLL_ARM;
    p->out = true;
    CHECK(urdos_ras_poll_outcome(&card, NULL, 0u));
    CHECK_EQ_U(p->step, URDOS_RAS_POLL_ARMED);
    /* A domain due whose setting was turned off since (no STORE DATA hook, a store written another way): no session. */
    poll_fresh(true);
    CHECK_EQ_U(put_setting(0u, "FF5003 800100"), URDOS_SD_STORE_OK);
    p->scan = false;
    p->first = false;
    p->d[0].flags = URDOS_RAS_POLL_F_ON | URDOS_RAS_POLL_F_DUE;
    p->d[0].interval = 3600u;
    CHECK(!urdos_ras_poll_start(&card));
    CHECK_EQ_U(card.scp81.sessions, 0u);
    CHECK(p->scan);
    (void)scp81_rig_run(20u, NULL);
    CHECK_EQ_U(p->d[0].flags, 0u);
    /* A value in the store that does not hold (written past the check): read as off, never as a setting. */
    {
        urdos_sd_store store;
        static const uint8_t bad[] = { 0x80u, 0x01u, 0x01u };

        test_work_begins();
        CHECK(urdos_sd_store_load(card.fs, 0u, &store));
        CHECK_EQ_U(urdos_sd_store_put_own(&store, URDOS_RAS_POLL_TAG, bad, sizeof(bad)), URDOS_SD_STORE_OK);
        CHECK_EQ_U(urdos_sd_store_save(card.fs, &store), URDOS_SD_STORE_OK);
        test_work_ends();
    }
    scp81_rig_reset();
    (void)scp81_rig_run(100u, NULL);
    CHECK_EQ_U(p->d[0].flags, 0u);
    CHECK_EQ_U(srig.timer_starts[URDOS_RAS_POLL_TIMER], 0u);
}

/* A poll due behind a session that is not a poll's waits for its end; a domain that is not selectable never polls. */
static void test_ras_poll_held(void)
{
    urdos_ras_poll *p = &card.scp81.poll;

    poll_fresh(true);
    CHECK_EQ_U(put_setting(0u, "FF5009 800101 820400000E10"), URDOS_SD_STORE_OK);
    CHECK_EQ_U(urdos_scp81_trigger(&card, 0u, (const uint8_t *)"\x81\x00", 2u), URDOS_SCP81_TAKEN);
    p->scan = false;
    p->first = false;
    p->d[0].flags = URDOS_RAS_POLL_F_ON | URDOS_RAS_POLL_F_DUE;
    p->d[0].interval = 3600u;
    CHECK(!urdos_ras_poll_start(&card));
    CHECK_EQ_U(p->d[0].polls, 0u);
    CHECK_EQ_U(p->running, 0u);
    CHECK(!card.scp81.queued);
    CHECK_EQ_U(card.scp81.sessions, 1u);
    CHECK(opened_n(2u));
    CHECK_EQ_U(card.scp81.sessions, 2u);
    CHECK_EQ_U(p->d[0].polls, 1u);
    CHECK(settle());
    /* The LOCKED supplementary domain (index 2) and the INSTALLED one (3), each on: no poll, no timer for them. */
    poll_fresh(false);
    params.given[2] = true;
    params.given[3] = true;
    CHECK_EQ_U(put_setting(2u, "FF5009 800101 820400000E10"), URDOS_SD_STORE_OK);
    CHECK_EQ_U(put_setting(3u, "FF5009 800101 820400000E10"), URDOS_SD_STORE_OK);
    scp81_rig_reset();
    (void)scp81_rig_run(200u, NULL);
    CHECK_EQ_U(p->d[2].flags, 0u);
    CHECK_EQ_U(p->d[3].flags, 0u);
    CHECK_EQ_U(srig.timer_starts[URDOS_RAS_POLL_TIMER], 0u);
    CHECK_EQ_U(ras.opened, 0u);
}

void test_ras_poll(void)
{
    test_ras_poll_table();
    test_ras_poll_store();
    test_ras_poll_timer();
    test_ras_poll_retry();
    test_ras_poll_two();
    test_ras_poll_store_data();
    test_ras_poll_schedule();
    test_ras_poll_held();
}
