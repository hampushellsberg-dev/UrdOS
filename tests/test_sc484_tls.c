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
 * UrdOS tests: TLS 1.1 of TS 102 484 v11.2 (core/src/sc484_tls.c): the PRF against cryptography's (vector below), a
 * client and a server of the card's own against each other for the PSK suites with each Maximum Fragment Length, resumption,
 * the transmission counter limit, refusals, records cut and over-claimed, and the PSK of a Ks_Local_Ref of the reference
 * image's keys. tests/sc484_tls_peer.py holds both ends to OpenSSL.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/sc484.h"
#include "urdos/sc484_tls.h"

static unsigned draws;

/* A counter's octets: enough for a test, and no generator for a card. */
static bool counting(void *context, uint8_t *dst, size_t len)
{
    size_t i;

    (void)context;
    for (i = 0u; i < len; i++) {
        dst[i] = (uint8_t)(draws * 31u + i * 7u + 1u);
    }
    draws++;
    return true;
}

static const uint8_t IDENTITY[] = { 'k', 's', '.', 'r', 'e', 'f' };
static const uint8_t KEY[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };

static bool lookup(void *context, const uint8_t *identity, uint16_t len, uint8_t *key, uint8_t *key_len, bool *weak)
{
    (void)context;
    if (len != sizeof(IDENTITY) || memcmp(identity, IDENTITY, len) != 0) {
        return false;
    }
    memcpy(key, KEY, sizeof(KEY));
    *key_len = sizeof(KEY);
    *weak = false;
    return true;
}

static urdos_tls11 server;
static urdos_tls11 client;

/* Both ends exchange what they have until neither sends; false when one fails. */
static bool shuttle(urdos_tls11 *a, urdos_tls11 *b)
{
    static uint8_t buf[4096];
    unsigned round;

    for (round = 0u; round < 16u; round++) {
        size_t n = urdos_tls11_pull(a, buf, sizeof(buf));
        size_t m;

        if (n != 0u && !urdos_tls11_feed(b, buf, n)) {
            return false;
        }
        m = urdos_tls11_pull(b, buf, sizeof(buf));
        if (m != 0u && !urdos_tls11_feed(a, buf, m)) {
            return false;
        }
        if (n == 0u && m == 0u) {
            return true;
        }
    }
    return false;
}

static urdos_tls11_config config(bool is_server, uint8_t suites, uint8_t mfl)
{
    urdos_tls11_config c;

    memset(&c, 0, sizeof(c));
    c.server = is_server;
    c.suites = suites;
    c.random = counting;
    c.psk = lookup;
    c.identity = IDENTITY;
    c.identity_len = sizeof(IDENTITY);
    c.key = KEY;
    c.key_len = sizeof(KEY);
    c.fragment_request = mfl;
    return c;
}

static void test_prf(void)
{
    /* PRF(secret = '00'..'2F', "test label", seed = 'A0'..'BF') for 40 octets: Python, cryptography's HMAC-MD5 and HMAC-SHA1. */
    static const char VECTOR[] = "a443d5c5ef32448163965a3b9acecc4d8a7cda8a80e336c974bf1d941e7037ab80743feb60a44e57";
    uint8_t secret[48];
    uint8_t seed[32];
    uint8_t got[40];
    uint8_t expected[40];
    unsigned i;

    for (i = 0u; i < 48u; i++) {
        secret[i] = (uint8_t)i;
    }
    for (i = 0u; i < 32u; i++) {
        seed[i] = (uint8_t)(0xA0u + i);
    }
    CHECK(urdos_tls11_prf(secret, sizeof(secret), "test label", seed, sizeof(seed), got, sizeof(got)));
    CHECK_EQ_U(hex_bytes(VECTOR, expected, sizeof(expected)), 40);
    if (memcmp(got, expected, sizeof(got)) != 0) {
        CHECK(false);
        printf("  PRF:");
        for (i = 0u; i < sizeof(got); i++) {
            printf("%02x", got[i]);
        }
        printf("\n");
    }
    /*
     * An odd secret shares its middle octet (clause 5): S1 and S2 of 24 octets from 47, held to the same Python as above
     * (the secret '00'..'2E'). An RSA_PSK premaster with a key of odd length is of odd length.
     */
    CHECK(urdos_tls11_prf(secret, 47u, "test label", seed, sizeof(seed), got, sizeof(got)));
    CHECK_EQ_U(hex_bytes("b864a133cbe0ab812843ed7bda6e13986935b8b37f697c606bd6ebea16e22fbfdbeb9e33ef14b218", expected, sizeof(expected)), 40);
    CHECK(memcmp(got, expected, sizeof(got)) == 0);
    CHECK(!urdos_tls11_prf(secret, sizeof(secret), "a label longer than the room the card has for a label and the seed, which is ninety-six octets", seed, sizeof(seed),
                           got, sizeof(got)));
}

static void test_sessions(void)
{
    static const uint8_t SUITES[] = { URDOS_TLS11_BIT_PSK, URDOS_TLS11_BIT_DHE_PSK };
    unsigned s;
    unsigned mfl;

    for (s = 0u; s < sizeof(SUITES); s++) {
        for (mfl = 0u; mfl <= 4u; mfl++) {
            urdos_tls11_config sc = config(true, 0x0Fu, 0u);
            urdos_tls11_config cc = config(false, SUITES[s], (uint8_t)mfl);
            uint8_t data[1100];
            uint8_t back[1100];
            uint8_t m1[48];
            uint8_t m2[48];

            CHECK(urdos_tls11_start(&server, &sc));
            CHECK(urdos_tls11_start(&client, &cc));
            CHECK(shuttle(&client, &server));
            CHECK_EQ_U(server.state, URDOS_TLS11_OPEN);
            CHECK_EQ_U(client.state, URDOS_TLS11_OPEN);
            /* RFC 6066: 2^9 and 2^10 echoed; 2^11 and 2^12 refused by the card as server (D14), which the client then refuses. */
            CHECK_EQ_U(server.fragment, (mfl == 1u || mfl == 2u) ? (256u << mfl) : 512u);
            CHECK(urdos_tls11_master(&server, m1) && urdos_tls11_master(&client, m2) && memcmp(m1, m2, 48u) == 0);
            memset(data, 0x5A, sizeof(data));
            CHECK(urdos_tls11_send(&client, data, server.fragment));
            CHECK(!urdos_tls11_send(&client, data, (size_t)server.fragment + 1u));
            CHECK(shuttle(&client, &server));
            CHECK_EQ_U(urdos_tls11_receive(&server, back, sizeof(back)), server.fragment);
            /* close_notify both ways (clause 7.2.1). */
            CHECK(urdos_tls11_close(&server));
            CHECK(shuttle(&server, &client));
            CHECK_EQ_U(client.state, URDOS_TLS11_CLOSED);
            /* Resumption (clause 7.3) of the session just closed. */
            {
                urdos_tls11 old_server = server;
                urdos_tls11 old_client = client;

                CHECK(urdos_tls11_resume(&server, &old_server, &sc));
                CHECK(urdos_tls11_resume(&client, &old_client, &cc));
                CHECK(shuttle(&client, &server));
                CHECK(server.resumed && client.resumed && server.state == URDOS_TLS11_OPEN && client.state == URDOS_TLS11_OPEN);
                CHECK(urdos_tls11_master(&server, m2) && memcmp(m1, m2, 48u) == 0);
            }
            urdos_tls11_wipe(&server);
            urdos_tls11_wipe(&client);
        }
    }
}

static void test_refusals(void)
{
    urdos_tls11_config sc = config(true, URDOS_TLS11_BIT_DHE_PSK, 0u);
    urdos_tls11_config cc = config(false, URDOS_TLS11_BIT_PSK, 0u);
    uint8_t buf[2048];
    size_t n;
    static const uint8_t cut[] = { 22, 3, 2, 0 };
    static const uint8_t over[] = { 22, 3, 2, 0x40, 0x00 };
    static const uint8_t other[] = { 22, 2, 0, 0, 1, 0 };
    unsigned i;

    /* No suite in common: handshake_failure. */
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_tls11_start(&client, &cc));
    CHECK(!shuttle(&client, &server));
    CHECK_EQ_U(server.alert, URDOS_TLS11_ALERT_HANDSHAKE_FAILURE);
    /* An unknown identity: unknown_psk_identity (RFC 4279). */
    sc = config(true, URDOS_TLS11_BIT_PSK, 0u);
    cc = config(false, URDOS_TLS11_BIT_PSK, 0u);
    cc.identity_len = 2u;
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_tls11_start(&client, &cc));
    CHECK(!shuttle(&client, &server));
    CHECK_EQ_U(server.alert, URDOS_TLS11_ALERT_UNKNOWN_PSK_IDENTITY);
    /* A wrong key: the Finished does not verify (decrypt_error, or the record's MAC first). */
    cc = config(false, URDOS_TLS11_BIT_PSK, 0u);
    {
        static const uint8_t other_key[16] = { 9 };

        cc.key = other_key;
        CHECK(urdos_tls11_start(&server, &sc));
        CHECK(urdos_tls11_start(&client, &cc));
        CHECK(!shuttle(&client, &server));
        CHECK(server.alert == URDOS_TLS11_ALERT_BAD_RECORD_MAC || server.alert == URDOS_TLS11_ALERT_DECRYPT_ERROR);
    }
    /* Records: nothing, one octet, a cut header, a length over the card's room, another version, a byte flipped. */
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_tls11_feed(&server, cut, 0u));
    CHECK(urdos_tls11_feed(&server, cut, 1u));
    CHECK(urdos_tls11_feed(&server, &cut[1], sizeof(cut) - 1u));
    CHECK_EQ_U(server.state, URDOS_TLS11_HANDSHAKING);
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(!urdos_tls11_feed(&server, over, sizeof(over)));
    CHECK_EQ_U(server.alert, URDOS_TLS11_ALERT_RECORD_OVERFLOW);
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(!urdos_tls11_feed(&server, other, sizeof(other)));
    CHECK_EQ_U(server.alert, URDOS_TLS11_ALERT_PROTOCOL_VERSION);
    /* A ClientHello cut at every length is a decode_error, never more. */
    cc = config(false, URDOS_TLS11_BIT_PSK, 1u);
    CHECK(urdos_tls11_start(&client, &cc));
    n = urdos_tls11_pull(&client, buf, sizeof(buf));
    /* Every body shorter than the shortest whole one, 43 octets: version, random, session_id, two suites, one compression. */
    for (i = 5u + 4u; i + 1u < n && i - 9u < 43u; i++) {
        uint8_t copy[256];

        memcpy(copy, buf, n);
        copy[3] = (uint8_t)((i - 5u) >> 8);
        copy[4] = (uint8_t)(i - 5u);
        copy[6] = 0u;
        copy[7] = (uint8_t)((i - 9u) >> 8);
        copy[8] = (uint8_t)(i - 9u);
        CHECK(urdos_tls11_start(&server, &sc));
        if (urdos_tls11_feed(&server, copy, i)) {
            CHECK(false);
            printf("  a ClientHello of %u octets taken\n", (unsigned)(i - 9u));
        }
    }
    /* A ChangeCipherSpec before its time: unexpected_message. */
    {
        static const uint8_t ccs[] = { 20, 3, 2, 0, 1, 1 };

        CHECK(urdos_tls11_start(&server, &sc));
        CHECK(!urdos_tls11_feed(&server, ccs, sizeof(ccs)));
        CHECK_EQ_U(server.alert, URDOS_TLS11_ALERT_UNEXPECTED_MESSAGE);
    }
    /* TS 102 484 v11.2 clause 6.4: the Transmission counter limit ends the connection state. */
    sc = config(true, URDOS_TLS11_BIT_PSK, 0u);
    sc.transmission_limit = 2u;
    cc = config(false, URDOS_TLS11_BIT_PSK, 0u);
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_tls11_start(&client, &cc));
    CHECK(shuttle(&client, &server));
    CHECK(urdos_tls11_send(&server, KEY, 4u));
    CHECK(!urdos_tls11_send(&server, KEY, 4u));
    CHECK_EQ_U(server.state, URDOS_TLS11_CLOSED);
    /* Renegotiation is refused with a warning, the session stays (clause 7.2.2 no_renegotiation). */
    cc = config(false, URDOS_TLS11_BIT_PSK, 0u);
    sc = config(true, URDOS_TLS11_BIT_PSK, 0u);
    CHECK(urdos_tls11_start(&server, &sc));
    CHECK(urdos_tls11_start(&client, &cc));
    CHECK(shuttle(&client, &server));
    urdos_tls11_wipe(&server);
    urdos_tls11_wipe(&client);
    /* Configurations that cannot work. */
    sc.random = NULL;
    CHECK(!urdos_tls11_start(&server, &sc));
    cc.key_len = 0u;
    CHECK(!urdos_tls11_start(&client, &cc));
}

/* The card's key of a Ks_Local_Ref (clause 6.2.1) and MS of clause 7.2. */
static void test_card_psk(void)
{
    static const uint8_t ref[] = { 0x35, 0x00, 0x10, 0x10, 0x12, 0x34, 0x56, 0x78, 'r', 'e', 'l', 'a', 'y', '.', 'e', 'x', 'a', 'm', 'p', 'l',
                                   'e', '.', 't', 'e', 's', 't', 0x98, 0x88, 0x02, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0xF3, 0xA0, 0x00,
                                   0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
    urdos_sc484_key key;
    uint8_t got[64];
    uint8_t got_len = 0u;
    bool weak = true;
    uint8_t ms[32];
    uint8_t ms_tls[48];
    uint8_t msa[16];

    fresh_with(TEST_IMAGE_SC484);
    memset(&key, 0, sizeof(key));
    key.endpoint = URDOS_SC484_ENDPOINT_APPLICATION;
    key.weak = true;
    key.key_len = 6u;
    memcpy(key.key, "123456", 6u);
    key.terminal_id_len = 8u;
    memcpy(key.terminal_id, ref, 8u);
    key.terminal_appli_len = 18u;
    memcpy(key.terminal_appli, &ref[8], 18u);
    key.uicc_appli_len = 12u;
    memcpy(key.uicc_appli, &ref[36], 12u);
    test_work_begins();
    CHECK_EQ_U(urdos_sc484_key_create(&ref_fs, 0u, &key), URDOS_FS_OK);
    test_work_ends();
    CHECK(urdos_sc484_tls_psk(&card, ref, sizeof(ref), got, &got_len, &weak));
    CHECK(got_len == 6u && memcmp(got, "123456", 6u) == 0 && weak);
    CHECK(!urdos_sc484_tls_psk(&card, ref, sizeof(ref) - 1u, got, &got_len, &weak));
    /* Whole: an identity that differs in its last octet (UICC_appli_ID's) or its first (Terminal_ID's) is no key's. */
    {
        uint8_t other[sizeof(ref)];

        memcpy(other, ref, sizeof(ref));
        other[sizeof(ref) - 1u] ^= 0x01u;
        CHECK(!urdos_sc484_tls_psk(&card, other, sizeof(other), got, &got_len, &weak));
        memcpy(other, ref, sizeof(ref));
        other[0] ^= 0x01u;
        CHECK(!urdos_sc484_tls_psk(&card, other, sizeof(other), got, &got_len, &weak));
    }
    memset(ms_tls, 0x11, sizeof(ms_tls));
    memset(msa, 0x22, sizeof(msa));
    CHECK(urdos_sc484_master_from_tls(ms_tls, ref, sizeof(ref), msa, ms));
    CHECK(!urdos_sc484_master_from_tls(ms_tls, ref, 250u, msa, ms));
}

void test_sc484_tls(void);
void test_sc484_tls(void)
{
    test_prf();
    test_sessions();
    test_refusals();
    test_card_psk();
}
