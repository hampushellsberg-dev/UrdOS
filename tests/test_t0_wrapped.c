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
 * UrdOS tests: a security domain's SCP03 session over T = 0, character by character through core/src/iso_t0.c
 * (a wrapped command's P3 is its Lc). The terminal here maps each C-APDU onto its C-TPDU as ETSI TS 102 221 v18.4 clauses
 * 7.3.1.1.1 to 7.3.1.1.4 have it (case 1: P3 '00'; case 2: P3 = Le; case 3: P3 = Lc and the data; case 4: Le cut
 * off) and sends the data portion only after the card's ACK (clause 7.3.1.1.3 step 2); '61 xx' is fetched with GET
 * RESPONSE (clause 7.3.1.1.5.2), '6C xx' resends the header (clause 7.3.1.1.5.1). A wrapped command carries its
 * C-MAC in its data field (GPC Amendment D v1.1.2 clause 6.2.4: "The length of the command message (Lc) shall be
 * incremented by 8"), so on the wire it is a case 3 or 4 command whatever its plain case; EXTERNAL AUTHENTICATE
 * has Lc '10' (Table 7-5). The off-card entity works on the card's session keys, as tests/test_domain.c does (the
 * derivation is pinned against pySim in tests/test_scp03.c), and is written from the figures of Amendment D alone.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "t1_terminal.h"
#include "urdos/crypto.h"
#include "urdos/iso_t0.h"
#include "urdos/lsi.h"
#include "urdos/random.h"
#include "urdos/scp03.h"

#define IMAGE (TEST_IMAGE_RFM | TEST_IMAGE_DOMAINS)
#define MAC_LEN 8u
#define BLOCK 16u
/* Bounds of the terminal's own loops: GET RESPONSE / '6C' rounds per command. */
#define ROUNDS 4u

static urdos_t0 t0;
static urdos_lsi lsi;
static uint8_t sent[URDOS_T0_SEND_MAX];
/* Set when a command did not run as the terminal sent it (no ACK for its data, or an ACK for a header without data). */
static bool broken;

typedef struct {
    uint8_t key_len;
    uint8_t s_enc[URDOS_SCP03_KEY_MAX];
    uint8_t s_mac[URDOS_SCP03_KEY_MAX];
    uint8_t s_rmac[URDOS_SCP03_KEY_MAX];
    uint8_t chaining[BLOCK];
    uint32_t counter;
    uint8_t level;
} host_t;

/* GPCS v2.4 Tables 11-11 and 11-12, TS 102 221 v18.4 Tables 10.3 and 10.4a: the class of a channel. */
static uint8_t class_of(uint8_t channel, bool globalplatform, bool secure)
{
    if (channel < 4u) {
        return (uint8_t)((globalplatform ? 0x80u : 0x00u) | (secure ? 0x04u : 0x00u) | channel);
    }
    return (uint8_t)((globalplatform ? 0xC0u : 0x40u) | (secure ? 0x20u : 0x00u) | (channel - 4u));
}

static size_t take(uint8_t octet)
{
    bool speed = false;

    return urdos_t0_take(&t0, octet, sent, sizeof(sent), &speed);
}

/*
 * One C-TPDU: the header, then the data under the ACK. The status word, 0 when the exchange broke; the data the card
 * sent after its ACK in data / *data_len.
 */
static unsigned tpdu(const uint8_t *apdu, size_t len, uint8_t *data, size_t *data_len)
{
    size_t lc = (len > 5u) ? apdu[4] : 0u;
    size_t n = 0u;
    size_t i;

    *data_len = 0u;
    for (i = 0u; i < 5u; i++) {
        /* Case 1 sends P3 '00' (clause 7.3.1.1.1); the others their fifth byte, Le or Lc. */
        n = take((i < 4u || len > 4u) ? apdu[i] : (uint8_t)0x00u);
        if (i < 4u && n != 0u) {
            broken = true;
            return 0u;
        }
    }
    if (lc != 0u) {
        /* Clause 7.3.1.1.3 step 2: the data portion goes under the control of the procedure byte; status ends it. */
        if (n != 1u || sent[0] != apdu[1]) {
            broken = true;
            return (n == 2u) ? (unsigned)((sent[0] << 8) | sent[1]) : 0u;
        }
        for (i = 0u; i < lc; i++) {
            n = take(apdu[5u + i]);
            if (i + 1u < lc && n != 0u) {
                broken = true;
                return 0u;
            }
        }
    } else if (n == 1u && sent[0] == apdu[1]) {
        /* The card read P3 as Lc where the terminal sent none: the bytes it waits for, so the layer is between again. */
        broken = true;
        for (i = 0u; i < 255u && n == 1u; i++) {
            n = take(0x00u);
        }
        return 0u;
    }
    if (n < 2u) {
        broken = true;
        return 0u;
    }
    if (n > 2u) {
        /* Clause 7.3.1.1.2: the ACK, the data, the status. */
        CHECK(lc == 0u && sent[0] == apdu[1]);
        memcpy(data, &sent[1], n - 3u);
        *data_len = n - 3u;
    }
    return (unsigned)((sent[n - 2u] << 8) | sent[n - 1u]);
}

/* A C-APDU whole: '61 xx' fetched on the command's channel, '6C xx' answered with the header again (clause 7.3.1.1.5). */
static unsigned exchange(uint8_t channel, const uint8_t *apdu, size_t len, uint8_t *rsp, size_t *rsp_len)
{
    uint8_t again[5];
    size_t got;
    unsigned sw = tpdu(apdu, len, rsp, rsp_len);
    unsigned round;

    for (round = 0u; round < ROUNDS && sw != 0u; round++) {
        if ((sw >> 8) == 0x61u) {
            uint8_t get_response[5] = { class_of(channel, false, false), 0xC0u, 0x00u, 0x00u, (uint8_t)sw };

            sw = tpdu(get_response, sizeof(get_response), rsp, &got);
            *rsp_len = got;
        } else if ((sw >> 8) == 0x6Cu && len == 5u) {
            memcpy(again, apdu, 4u);
            again[4] = (uint8_t)sw;
            sw = tpdu(again, sizeof(again), rsp, &got);
            *rsp_len = got;
        } else {
            break;
        }
    }
    return sw;
}

static unsigned exchange_hex(uint8_t channel, const char *hex, uint8_t *rsp, size_t *rsp_len)
{
    uint8_t apdu[5u + 255u + 1u];

    return exchange(channel, apdu, hex_bytes(hex, apdu, sizeof(apdu)), rsp, rsp_len);
}

/* Amendment D v1.1.2 clause 6.2.4 and Figure 6-1: over the MAC chaining value and the message. */
static void host_mac(const host_t *host, const uint8_t *key, const uint8_t *message, size_t len, uint8_t mac[BLOCK])
{
    uint8_t input[BLOCK + 5u + 255u + 2u];

    memcpy(input, host->chaining, BLOCK);
    memcpy(&input[BLOCK], message, len);
    CHECK(urdos_aes_cmac(key, host->key_len, input, BLOCK + len, mac, BLOCK));
}

/* Clauses 6.2.6 and 6.2.7: CBC from the ICV, the counter block ('80' in front for a response) ciphered under S-ENC. */
static void host_cbc(const host_t *host, bool response, bool decrypt, uint8_t *data, size_t len)
{
    uint8_t work[BLOCK + 256u];

    memset(work, 0, BLOCK);
    work[0] = response ? 0x80u : 0x00u;
    work[12] = (uint8_t)(host->counter >> 24);
    work[13] = (uint8_t)(host->counter >> 16);
    work[14] = (uint8_t)(host->counter >> 8);
    work[15] = (uint8_t)host->counter;
    if (decrypt) {
        CHECK(urdos_aes_cbc(host->s_enc, host->key_len, false, work, BLOCK, work));
    }
    memcpy(&work[BLOCK], data, len);
    CHECK(urdos_aes_cbc(host->s_enc, host->key_len, decrypt, work, BLOCK + len, work));
    memcpy(data, &work[BLOCK], len);
}

/* A plain command wrapped for the host's level (clauses 6.2.4 and 6.2.6), sent in `cla`; Le kept where it had one. */
static size_t host_wrap(host_t *host, uint8_t cla, const uint8_t *plain, size_t plain_len, uint8_t *rsp)
{
    uint8_t mac[BLOCK];
    size_t lc = (plain_len > 5u) ? plain[4] : 0u;
    bool with_le = plain_len == 5u || plain_len == 6u + lc;
    size_t n = lc;

    host->counter++;
    memcpy(rsp, plain, 4u);
    rsp[0] = 0x84u;
    if (lc != 0u) {
        memcpy(&rsp[5], &plain[5], lc);
    }
    if ((host->level & URDOS_SCP03_C_DECRYPTION) != 0u && lc != 0u) {
        rsp[5u + n++] = 0x80u;
        while (n % BLOCK != 0u) {
            rsp[5u + n++] = 0x00u;
        }
        host_cbc(host, false, false, &rsp[5], n);
    }
    rsp[4] = (uint8_t)(n + MAC_LEN);
    host_mac(host, host->s_mac, rsp, 5u + n, mac);
    memcpy(host->chaining, mac, BLOCK);
    memcpy(&rsp[5u + n], mac, MAC_LEN);
    rsp[0] = cla;
    n += 5u + MAC_LEN;
    if (with_le) {
        rsp[n++] = 0x00u;
    }
    return n;
}

/* Clauses 6.2.5 and 6.2.7: the response checked and deciphered; false when its R-MAC or its padding is wrong. */
static bool host_unwrap(const host_t *host, const uint8_t *data, size_t len, unsigned sw, uint8_t *rsp, size_t *rsp_len)
{
    uint8_t message[256u + 2u];
    uint8_t mac[BLOCK];
    size_t n;

    if ((host->level & URDOS_SCP03_R_MAC) == 0u) {
        memcpy(rsp, data, len);
        *rsp_len = len;
        return true;
    }
    if (len < MAC_LEN || sw != 0x9000u) {
        return false;
    }
    n = len - MAC_LEN;
    memcpy(message, data, n);
    message[n] = (uint8_t)(sw >> 8);
    message[n + 1u] = (uint8_t)sw;
    host_mac(host, host->s_rmac, message, n + 2u, mac);
    if (memcmp(mac, &data[n], MAC_LEN) != 0) {
        return false;
    }
    memcpy(rsp, data, n);
    if ((host->level & URDOS_SCP03_R_ENCRYPTION) != 0u && n != 0u) {
        if (n % BLOCK != 0u) {
            return false;
        }
        host_cbc(host, true, true, rsp, n);
        while (n != 0u && rsp[n - 1u] == 0x00u) {
            n--;
        }
        if (n == 0u || rsp[n - 1u] != 0x80u) {
            return false;
        }
        n--;
    }
    *rsp_len = n;
    return true;
}

/* The off-card entity on the session INITIALIZE UPDATE left in `scp`, at `level`. */
static void host_from(host_t *host, const urdos_scp03 *scp, uint8_t level)
{
    memset(host, 0, sizeof(*host));
    host->key_len = scp->key_len;
    memcpy(host->s_enc, scp->s_enc, sizeof(host->s_enc));
    memcpy(host->s_mac, scp->s_mac, sizeof(host->s_mac));
    memcpy(host->s_rmac, scp->s_rmac, sizeof(host->s_rmac));
    host->level = level;
}

/* EXTERNAL AUTHENTICATE (Table 7-5): the host cryptogram, its C-MAC over class '84' (clause 6.2.4), sent in `cla`. */
static void external_authenticate(host_t *host, const urdos_scp03 *scp, uint8_t cla, uint8_t apdu[21])
{
    uint8_t mac[BLOCK];

    apdu[0] = 0x84u;
    apdu[1] = 0x82u;
    apdu[2] = host->level;
    apdu[3] = 0x00u;
    apdu[4] = 0x10u;
    memcpy(&apdu[5], scp->host_cryptogram, URDOS_SCP03_CHALLENGE);
    host_mac(host, host->s_mac, apdu, 13u, mac);
    memcpy(host->chaining, mac, BLOCK);
    memcpy(&apdu[13], mac, MAC_LEN);
    apdu[0] = cla;
}

/* What every route answers to the wrapped GET STATUS: the first route's plain response (one image for all). */
static uint8_t status_reference[256];
static size_t status_reference_len;

/* A command of the basic channel between the session's commands: the terminal's STATUS poll (TS 102 221 v18.4 clause
 * 14.5.2). */
static void status_poll(void)
{
    uint8_t rsp[URDOS_T0_SEND_MAX];
    size_t rsp_len;

    CHECK_EQ_U(exchange_hex(0u, "80F2000C00", rsp, &rsp_len), 0x9000u);
}

/*
 * One session to the MNO-SD of `lse` on `channel` at `level`: SELECT, INITIALIZE UPDATE (Table 7-2), EXTERNAL
 * AUTHENTICATE (Table 7-5), a wrapped GET STATUS (case 4, its data ciphered at C-DECRYPTION) and a wrapped GET DATA
 * (case 2 in the plain, case 4 on the wire), each answered over T = 0 as the APDU-level card answers it.
 */
static void session(urdos_card *lse, uint8_t channel, uint8_t level)
{
    static const uint8_t get_status[] = { 0x80u, 0xF2u, 0x40u, 0x02u, 0x02u, 0x4Fu, 0x00u, 0x00u };
    static const uint8_t get_data[] = { 0x80u, 0xCAu, 0x00u, 0xE0u, 0x00u };
    uint8_t apdu[5u + 255u + 1u];
    uint8_t rsp[URDOS_T0_SEND_MAX];
    uint8_t plain[256];
    size_t rsp_len = 0u;
    size_t plain_len = 0u;
    size_t len;
    char hex[64];
    unsigned c;
    urdos_scp03 *scp;
    host_t host;

    broken = false;
    /* An extended channel is opened for a terminal that declared them (TS 102 221 v18.4 clause 11.1.19.2.2, tag '81'). */
    if (channel >= 4u) {
        CHECK_EQ_U(exchange_hex(0u, "80AA000004A9028100", rsp, &rsp_len), 0x9000u);
    }
    /* MANAGE CHANNEL open up to the channel (case 2): the next free one each time. */
    for (c = 1u; c <= channel; c++) {
        CHECK_EQ_U(exchange_hex(0u, "0070000001", rsp, &rsp_len), 0x9000u);
        CHECK(rsp_len == 1u && rsp[0] == c);
    }
    snprintf(hex, sizeof(hex), "%02XA4040008" TEST_MNO_SD "00", class_of(channel, false, false));
    CHECK_EQ_U(exchange_hex(channel, hex, rsp, &rsp_len), 0x9000u);
    CHECK(rsp_len > 2u && rsp[0] == 0x6Fu);
    if (channel != 0u) {
        status_poll();
        /*
         * Outside a session, a GET STATUS of the domain on its channel after a command of the basic channel: case 4,
         * P3 is Lc (GPCS v2.4 Table 11-32: "Search criteria (and C-MAC if present)"), refused after its data for want
         * of a session (Table 11-2: AUTHENTICATED).
         */
        snprintf(hex, sizeof(hex), "%02XF24002024F0000", class_of(channel, true, false));
        CHECK_EQ_U(exchange_hex(channel, hex, rsp, &rsp_len), 0x6982u);
        CHECK(!broken);
    }
    /* INITIALIZE UPDATE, key version '30': '61 1D', then the 29 octets of Table 7-3. */
    snprintf(hex, sizeof(hex), "%02X50300008" "0102030405060708" "00", class_of(channel, true, false));
    CHECK_EQ_U(exchange_hex(channel, hex, rsp, &rsp_len), 0x9000u);
    CHECK_EQ_U(rsp_len, 29u);
    scp = urdos_domain_session_of(lse, channel);
    CHECK(scp != NULL && !broken);
    if (scp == NULL || broken) {
        return;
    }
    host_from(&host, scp, level);
    if (channel != 0u) {
        status_poll();
    }
    external_authenticate(&host, scp, class_of(channel, true, true), apdu);
    CHECK_EQ_U(exchange(channel, apdu, 21u, rsp, &rsp_len), 0x9000u);
    CHECK(!broken);
    CHECK_EQ_U(urdos_scp03_level(scp), URDOS_SCP03_AUTHENTICATED | level);
    if (broken || urdos_scp03_level(scp) != (URDOS_SCP03_AUTHENTICATED | level)) {
        return;
    }
    /* The terminal's poll inside the session (on the session's own channel for the basic one: the card's, no C-MAC). */
    status_poll();
    /* GET STATUS wrapped: '61 xx', the transport's GET RESPONSE, then the response, R-MAC'd and ciphered as the level says. */
    len = host_wrap(&host, class_of(channel, true, true), get_status, sizeof(get_status), apdu);
    CHECK_EQ_U(exchange(channel, apdu, len, rsp, &rsp_len), 0x9000u);
    CHECK(!broken);
    CHECK(host_unwrap(&host, rsp, rsp_len, 0x9000u, plain, &plain_len));
    CHECK(plain_len > 2u && plain[0] == 0xE3u);
    if (status_reference_len == 0u && plain_len <= sizeof(status_reference)) {
        memcpy(status_reference, plain, plain_len);
        status_reference_len = plain_len;
    }
    CHECK(plain_len == status_reference_len && memcmp(plain, status_reference, plain_len) == 0);
    if (channel != 0u) {
        status_poll();
    }
    /* GET DATA 'E0' wrapped: never '6C xx' (a case 2 header's), '61 xx' and the Key Information Template. */
    len = host_wrap(&host, class_of(channel, true, true), get_data, sizeof(get_data), apdu);
    CHECK_EQ_U(len, 14u);
    CHECK_EQ_U(exchange(channel, apdu, len, rsp, &rsp_len), 0x9000u);
    CHECK(!broken);
    CHECK(host_unwrap(&host, rsp, rsp_len, 0x9000u, plain, &plain_len));
    CHECK(plain_len > 2u && plain[0] == 0xE0u);
    /* Both counted by the session (clause 6.2.6), which is still open at the level. */
    CHECK_EQ_U(scp->counter, 2u);
    CHECK_EQ_U(urdos_scp03_level(scp), URDOS_SCP03_AUTHENTICATED | level);
}

/* Table 7-6's levels with C-MAC: alone, with C-DECRYPTION, with R-MAC, with everything. */
static const uint8_t LEVELS[4] = { 0x01u, 0x03u, 0x13u, 0x33u };

/* The card's own T = 0 layer: the basic channel, a standard logical channel and an extended one. */
static void test_t0_wrapped_channels(void)
{
    static const uint8_t channels[3] = { 0u, 1u, 4u };
    uint8_t atr[URDOS_ATR_MAX];
    unsigned c;
    unsigned l;

    for (c = 0u; c < 3u; c++) {
        for (l = 0u; l < 4u; l++) {
            fresh_with(IMAGE);
            (void)urdos_t0_activate(&t0, &card, true, atr, sizeof(atr));
            session(&card, channels[c], LEVELS[l]);
            CHECK(urdos_t0_between(&t0));
        }
    }
}

/*
 * Through the LSE base (TS 102 221 v18.4 clauses 7.5 and 8.10): LSIs indicated by PPS2 b1 (Table 6.7), configured, LSI 1
 * selected, the session on LSE 1 (the same image, its own card), on its basic and on a logical channel.
 */
static void test_t0_wrapped_lsi(void)
{
    static const uint8_t pps_lsi[] = { 0xFFu, 0x20u, 0x81u, 0x5Eu };
    uint8_t atr[URDOS_ATR_MAX];
    uint8_t rsp[URDOS_T0_SEND_MAX];
    size_t rsp_len;
    urdos_card *lses[2];
    unsigned c;
    unsigned l;
    size_t n = 0u;
    size_t i;

    for (c = 0u; c < 2u; c++) {
        for (l = 0u; l < 4u; l++) {
            fresh_with(IMAGE);
            lses[0] = &card;
            lses[1] = t1_second_lse();
            CHECK(urdos_lsi_init(&lsi, lses, 2u));
            (void)urdos_t0_atr_first(&t0, &card, true, atr, sizeof(atr));
            t0.lsi = &lsi;
            urdos_t0_start(&t0);
            for (i = 0u; i < sizeof(pps_lsi); i++) {
                n = take(pps_lsi[i]);
            }
            CHECK(n == sizeof(pps_lsi) && memcmp(sent, pps_lsi, n) == 0 && lsi.used);
            CHECK_EQ_U(exchange_hex(0u, "807C04000380011F00", rsp, &rsp_len), 0x9000u);
            CHECK_EQ_U(exchange_hex(0u, "807C0001", rsp, &rsp_len), 0x9000u);
            CHECK_EQ_U(lsi.selected, 1u);
            session(lses[1], (uint8_t)c, LEVELS[l]);
            /* The session was LSE 1's: LSE 0 has none. */
            CHECK(urdos_domain_session_of(&card, (uint8_t)c) == NULL);
            /*
             * LSE 1's generator lives in the crypto library's one arena, which the next fresh_with starts empty again
             * (urdos_card_init): it ends here, while its memory is still the arena's, as a power-off would end it.
             */
            urdos_random_clear(&lses[1]->random);
        }
    }
}

/* The card's direction of P3 for a header (urdos_card_p3_is_le), the input of iso_t0.c and cmd_lsi.c. */
static bool le(const char *hex)
{
    uint8_t header[5];

    CHECK_EQ_U(hex_bytes(hex, header, sizeof(header)), 5u);
    return urdos_card_p3_is_le(&card, header);
}

/* A session to the domain selected on `channel` at `level`, opened at the APDU level: EXTERNAL AUTHENTICATE's status. */
static unsigned open_apdu(uint8_t channel, uint8_t level)
{
    uint8_t apdu[21];
    char hex[48];
    host_t host;
    urdos_scp03 *scp;

    snprintf(hex, sizeof(hex), "%02X50300008" "0102030405060708", class_of(channel, true, false));
    CHECK_EQ_U(run_hex(hex), 0x611Du);
    scp = urdos_domain_session_of(&card, channel);
    CHECK(scp != NULL);
    if (scp == NULL) {
        return 0u;
    }
    host_from(&host, scp, level);
    external_authenticate(&host, scp, class_of(channel, true, true), apdu);
    return run(apdu, sizeof(apdu));
}

/*
 * The direction of P3, header by header, in each state of the channel: no domain, a domain without a session, an initiated
 * one (INITIALIZE UPDATE only), a session at '00' (no secure messaging expected, Table 7-6), one at C-MAC; and a domain's
 * channel judged after a command of another channel. Lc (false) exactly for EXTERNAL AUTHENTICATE of a GlobalPlatform
 * class and for a class with secure messaging inside a session with C-MAC (Amendment D v1.1.2 Table 7-5, clause 6.2.4);
 * every other header as its command's own case, an SM class refused on its header.
 */
static void test_t0_wrapped_directions(void)
{
    /* No domain on the basic channel (the MF): an SM class is refused on its header, EXTERNAL AUTHENTICATE included. */
    fresh_with(IMAGE);
    CHECK(le("04A4000402"));
    CHECK(le("8482010010"));
    CHECK(!le("00A4000402"));
    /* The MNO-SD selected, no session: EXTERNAL AUTHENTICATE carries its data whatever its class says of SM. */
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK(!le("8482010010"));
    CHECK(!le("8082010010"));
    CHECK(le("84F240020A"));
    CHECK(le("84CA00E008"));
    CHECK(!le("80F2400202"));
    CHECK(le("80CA00E000"));
    /* '82' of an interindustry class is no EXTERNAL AUTHENTICATE of Table 7-5 (GPCS v2.4 Table 11-11: '8X' is GP's). */
    CHECK(le("0082000010"));
    /* Initiated: no level yet (clause 5.5), an SM class refused on its header. */
    CHECK_EQ_U(run_hex("8050300008" "0102030405060708"), 0x611Du);
    CHECK(le("84F240020A"));
    CHECK(!le("8482010010"));
    /*
     * A session at '00' would expect no C-MAC (Table 7-6). UICCC-07: the card refuses EXTERNAL AUTHENTICATE with
     * P1 '00' to a domain in SECURED ('69 85', core/src/card.c, tests/test_domain.c test_domain_level_00), which
     * the MNO-SD of the image is, so no such session opens: its SM class is refused on its header as with none.
     */
    CHECK_EQ_U(open_apdu(0u, 0x00u), 0x6985u);
    CHECK(urdos_domain_session_of(&card, 0u) == NULL || urdos_scp03_level(urdos_domain_session_of(&card, 0u)) == 0u);
    CHECK(le("84F240020A"));
    CHECK(!le("80F2400202"));
    /* At C-MAC: every SM class but the transport's GET RESPONSE; a class without SM keeps its own case; the STATUS poll. */
    fresh_with(IMAGE);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(open_apdu(0u, 0x01u), 0x9000u);
    CHECK(!le("84F240020A"));
    CHECK(!le("84CA00E008"));
    CHECK(!le("84B0000008"));
    CHECK(!le("8482010010"));
    CHECK(le("80CA00E000"));
    CHECK(!le("80F2400202"));
    CHECK(le("00C0000010"));
    CHECK(le("04C0000010"));
    CHECK(le("80F2000C00"));
    /*
     * Channels: the MNO-SD on 0 and 1, a session at C-MAC on 1 only, then a command of the basic channel. The headers of
     * channel 1 by channel 1's selection and session, channel 0's by its own (a domain, no session), channel 2 (opened from
     * the basic channel: no application, TS 102 221 v18.4 Table 8.3) by its none.
     */
    fresh_with(IMAGE);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("0070000001"), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(run_hex("01A4040008" TEST_MNO_SD), TEST_MNO_SD_FCI_SW);
    CHECK_EQ_U(open_apdu(1u, 0x01u), 0x9000u);
    CHECK_EQ_U(run_hex("80F2000C00"), 0x9000u);
    CHECK_EQ_U(card.channel, 0u);
    CHECK(!le("85F240020A"));
    CHECK(!le("81F2400202"));
    CHECK(le("81CA00E000"));
    CHECK(le("84F240020A"));
    CHECK(!le("80F2400202"));
    CHECK(le("86F240020A"));
    CHECK(le("86B0000008"));
}

void test_t0_wrapped(void);
void test_t0_wrapped(void)
{
    test_t0_wrapped_directions();
    test_t0_wrapped_channels();
    test_t0_wrapped_lsi();
}
