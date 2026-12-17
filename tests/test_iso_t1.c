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
 * UrdOS tests: the card's side of T = 1 (urdos/iso_t1.h), block by block, held to TS 102 221 v18.4 clause 7.2.3 (Tables
 * 7.3 to 7.9) and to the card's own answers; the ATR that offers it (urdos/atr.h) and the PPS that selects it.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "t1_terminal.h"
#include "urdos/atr.h"
#include "urdos/iso_t0.h"
#include "urdos/iso_t1.h"
#include "urdos/lsi.h"

/* The USIM selected and its PIN verified: what '6F20' (300 octets, transparent) asks before it is read. */
#define TO_USIM "00A4040C0CA0000000871002FF49FF0589"
#define PIN1 "002000010830303030FFFFFFFF"

static uint8_t got[URDOS_T1_BLOCK_MAX];

/* ---- The ATR (TS 102 221 v18.4 clause 6.3, Annex D example 2) ---- */

static void test_atr_offers_t1(void)
{
    uint8_t plain[URDOS_ATR_MAX];
    uint8_t offer[URDOS_ATR_MAX];
    size_t n;
    size_t m;
    size_t i;
    uint8_t x = 0u;
    urdos_features f = urdos_build_features;
    int euicc;

    for (euicc = 0; euicc < 2; euicc++) {
        f.euicc_functions = euicc != 0;
        n = urdos_atr_build(&f, plain, sizeof(plain));
        /* Nothing offered: the plain ATR of urdos_atr_build, byte for byte. */
        CHECK_EQ_U(urdos_atr_build_offer(&f, 0u, offer, sizeof(offer)), n);
        CHECK(memcmp(plain, offer, n) == 0);
        m = urdos_atr_build_offer(&f, URDOS_ATR_T1, offer, sizeof(offer));
        /* TD1 '80' T = 0; TD2 'B1' TA3 TB3 TD3 and T = 1; IFSC 'FE'; TB3 BWI 4 CWI 5; TD3 T = 15 with TA4 (and TB4). */
        CHECK(m == n + 3u && offer[3] == 0x80u && offer[4] == 0xB1u && offer[5] == 0xFEu && offer[6] == 0x45u);
        CHECK(offer[7] == (euicc ? 0x3Fu : 0x1Fu));
        CHECK((offer[6] & 0x0Fu) <= 5u && (offer[6] >> 4) <= 4u);
        /* The rest is the plain ATR's from its TA after T = 15 on, and TCK closes it. */
        CHECK(memcmp(&offer[8], &plain[5], n - 6u) == 0);
        x = 0u;
        for (i = 1u; i < m; i++) {
            x ^= offer[i];
        }
        CHECK_EQ_U(x, 0u);
        /* LSIs: the first TB after T = 15 '81', or '83' with the eUICC's b2 (TS 102 230-2 v17.5 clause 6.4.3.3 EXAMPLE). */
        m = urdos_atr_build_offer(&f, URDOS_ATR_LSI, offer, sizeof(offer));
        CHECK(m == (euicc ? n : n + 1u) && offer[4] == 0x3Fu && offer[6] == (euicc ? 0x83u : 0x81u));
        m = urdos_atr_build_offer(&f, URDOS_ATR_T1 | URDOS_ATR_LSI, offer, sizeof(offer));
        CHECK(m == (euicc ? n + 3u : n + 4u) && m <= URDOS_ATR_MAX && offer[7] == 0x3Fu && offer[9] == (euicc ? 0x83u : 0x81u));
        /* A buffer one short: nothing. */
        CHECK_EQ_U(urdos_atr_build_offer(&f, URDOS_ATR_T1 | URDOS_ATR_LSI, offer, m - 1u), 0u);
    }
}

/* ---- The PPS (clause 6.4): T = 1 selected, PPS2 by Table 6.7 ---- */

static size_t pps(urdos_t0 *t0, const uint8_t *request, size_t len, uint8_t *answer, bool *speed)
{
    size_t i;
    size_t n = 0u;

    for (i = 0u; i < len; i++) {
        n = urdos_t0_take(t0, request[i], answer, URDOS_T0_SEND_MAX, speed);
        if (i + 1u < len && n != 0u) {
            return 0u;
        }
    }
    return n;
}

static size_t pps_on(uint8_t interfaces, urdos_lsi *lsi, const uint8_t *request, size_t len, uint8_t *answer, bool *speed)
{
    static urdos_t0 t0;
    uint8_t atr[URDOS_ATR_MAX];

    fresh();
    card.interfaces = interfaces;
    urdos_card_power_off(&card);
    (void)urdos_t0_atr_first(&t0, &card, true, atr, sizeof(atr));
    t0.lsi = lsi;
    urdos_t0_start(&t0);
    return pps(&t0, request, len, answer, speed);
}

static void test_pps(void)
{
    static uint8_t answer[URDOS_T0_SEND_MAX];
    static const uint8_t t1_fast[] = { 0xFF, 0x11, 0x95, 0x7B };
    static const uint8_t t1_plain[] = { 0xFF, 0x01, 0xFE };
    static const uint8_t t2[] = { 0xFF, 0x02, 0xFD };
    /* PPS1 '95' and PPS2: '81' (LSIs), '82' (eUICC, not in this ATR), '90' (low impedance, offered by none), '00'. */
    static const uint8_t lsi_pps2[] = { 0xFF, 0x31, 0x95, 0x81, 0xDA };
    static const uint8_t euicc_pps2[] = { 0xFF, 0x30, 0x95, 0x82, 0xD8 };
    static const uint8_t impedance_pps2[] = { 0xFF, 0x30, 0x95, 0x90, 0xCA };
    static const uint8_t zero_pps2[] = { 0xFF, 0x20, 0x00, 0xDF };
    static const uint8_t with_pps3[] = { 0xFF, 0x50, 0x95, 0x01, 0x3B };
    static urdos_lsi lsi;
    urdos_card *lses[1];
    bool speed = false;
    size_t n;

    /* T = 1 offered: PPS0 '11' with PPS1 '95' echoed, the speed taken. */
    n = pps_on(URDOS_ATR_T1, NULL, t1_fast, sizeof(t1_fast), answer, &speed);
    CHECK(n == 4u && memcmp(answer, t1_fast, 4u) == 0 && speed);
    n = pps_on(URDOS_ATR_T1, NULL, t1_plain, sizeof(t1_plain), answer, &speed);
    CHECK(n == 3u && memcmp(answer, t1_plain, 3u) == 0 && !speed);
    /* Not offered: no answer, as before; T = 2 never. */
    CHECK_EQ_U(pps_on(0u, NULL, t1_fast, sizeof(t1_fast), answer, &speed), 0u);
    CHECK_EQ_U(pps_on(URDOS_ATR_T1, NULL, t2, sizeof(t2), answer, &speed), 0u);
    /* PPS2 '81' on a card that offers LSIs: echoed with PPS1, and the LSE base told LSIs are used. */
    lses[0] = &card;
    fresh();
    CHECK(urdos_lsi_init(&lsi, lses, 1u));
    n = pps_on(URDOS_ATR_T1 | URDOS_ATR_LSI, &lsi, lsi_pps2, sizeof(lsi_pps2), answer, &speed);
    CHECK(n == 5u && memcmp(answer, lsi_pps2, 5u) == 0 && speed && lsi.used);
    /* PPS2 with a bit the ATR did not offer: left out, PPS1 kept (sweep row: "answer without PPS2 (keeping PPS1)"). */
    n = pps_on(0u, NULL, euicc_pps2, sizeof(euicc_pps2), answer, &speed);
    CHECK(n == 4u && answer[1] == 0x10u && answer[2] == 0x95u && answer[3] == (uint8_t)(0xFFu ^ 0x10u ^ 0x95u) && speed);
    n = pps_on(URDOS_ATR_LSI, NULL, impedance_pps2, sizeof(impedance_pps2), answer, &speed);
    CHECK(n == 4u && answer[1] == 0x10u && answer[2] == 0x95u);
    /* PPS2 '00' (TS 102 230-2 v17.5 clause 6.4.3.3 step 2), on a card with a first TB after T = 15: echoed; LSIs not used. */
    lses[0] = &card;
    CHECK(urdos_lsi_init(&lsi, lses, 1u));
    n = pps_on(URDOS_ATR_LSI, &lsi, zero_pps2, sizeof(zero_pps2), answer, &speed);
    CHECK(n == 4u && memcmp(answer, zero_pps2, 4u) == 0 && !lsi.used && !speed);
    /* The same on a card with no such TB: PPS2 not to be used, left out. */
    n = pps_on(0u, NULL, zero_pps2, sizeof(zero_pps2), answer, &speed);
    CHECK(n == 3u && answer[1] == 0x00u);
    /* PPS3 left out, PPS1 kept. */
    n = pps_on(0u, NULL, with_pps3, sizeof(with_pps3), answer, &speed);
    CHECK(n == 4u && answer[1] == 0x10u && answer[2] == 0x95u && speed);
}

/* ---- Blocks ---- */

static void test_frames(void)
{
    t1_terminal t;
    size_t n;

    t1_open(&t, 0u, NULL);
    /* Case 2: READ BINARY of EF.ICCID after its SELECT: one I-block, NAD '00', LRC right, the APDU's answer whole. */
    CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C022FE2"), 0x9000u);
    CHECK_EQ_U(t1_apdu_hex(&t, "00B000000A"), 0x9000u);
    CHECK_EQ_U(t.r_len, 12u);
    CHECK(t.last_in[0] == 0x00u && urdos_t1_lrc(t.last_in, t.last_in_len) == 0u);
    /* N(S) alternates from 0 (clause 7.2.3.3): two exchanges, two I-blocks I(0) then I(1) from the card. */
    CHECK_EQ_U(t.card_ns, 0u);
    CHECK_EQ_U(t.blocks_in, 2u);

    /* EDC wrong: R(N(R)) with '1', no INF (TS 102 230-2 v17.5 clause 6.5.2.3.2.4.3 step 4). */
    t1_open(&t, 0u, NULL);
    n = t1_raw(&t, 0x00u, 0x00u, (const uint8_t *)"\x00\xA4\x00\x0C\x02\x2F\xE2", 7u, T1_BAD_EDC, got);
    CHECK(n == 4u && got[1] == 0x81u && got[2] == 0u && urdos_t1_lrc(got, 4u) == 0u);
    /* A parity error in one character: the same. */
    n = t1_raw(&t, 0x00u, 0x00u, (const uint8_t *)"\x00\xA4\x00\x0C\x02\x2F\xE2", 7u, T1_PARITY, got);
    CHECK(n == 4u && got[1] == 0x81u);
    /* N(S) not the expected (1 at the start): '2', the R-block names 0. */
    n = t1_raw(&t, 0x00u, 0x40u, (const uint8_t *)"\x00\xA4\x00\x0C\x02\x2F\xE2", 7u, 0u, got);
    CHECK(n == 4u && got[1] == 0x82u);
    /* RFU bits of an I-block's PCB, of an R-block's, an R-block code RFU, an S-block RFU code and VPP: '2'. */
    CHECK(t1_raw(&t, 0x00u, 0x01u, NULL, 0u, 0u, got) == 4u && got[1] == 0x82u);
    CHECK(t1_raw(&t, 0x00u, 0xA0u, NULL, 0u, 0u, got) == 4u && got[1] == 0x82u);
    CHECK(t1_raw(&t, 0x00u, 0x83u, NULL, 0u, 0u, got) == 4u && got[1] == 0x82u);
    CHECK(t1_raw(&t, 0x00u, 0xC4u, NULL, 0u, 0u, got) == 4u && got[1] == 0x82u);
    CHECK(t1_raw(&t, 0x00u, 0xC5u, NULL, 0u, 0u, got) == 4u && got[1] == 0x82u);
    /* S(WTX request) is the card's to send; responses it did not ask for are invalid. */
    CHECK(t1_raw(&t, 0x00u, 0xC3u, (const uint8_t *)"\x01", 1u, 0u, got) == 4u && got[1] == 0x82u);
    CHECK(t1_raw(&t, 0x00u, 0xE1u, (const uint8_t *)"\x20", 1u, 0u, got) == 4u && got[1] == 0x82u);
    CHECK(t1_raw(&t, 0x00u, 0xE0u, NULL, 0u, 0u, got) == 4u && got[1] == 0x82u);
    CHECK(t1_raw(&t, 0x00u, 0xE3u, (const uint8_t *)"\x01", 1u, 0u, got) == 4u && got[1] == 0x82u);
    /* A NAD that is not '00' without LSIs named by it (TS 102 230-2 v17.5 clause 6.5.2.3.2.1.3 steps 5 to 10). */
    CHECK(t1_raw(&t, 0x01u, 0x00u, (const uint8_t *)"\x00\xA4\x00\x0C\x02\x2F\xE2", 7u, 0u, got) == 4u && got[1] == 0x82u);
    CHECK(t1_raw(&t, 0x10u, 0x00u, (const uint8_t *)"\x00\xA4\x00\x0C\x02\x2F\xE2", 7u, 0u, got) == 4u && got[1] == 0x82u);
    CHECK(t1_raw(&t, 0x80u, 0x00u, (const uint8_t *)"\x00\xA4\x00\x0C\x02\x2F\xE2", 7u, 0u, got) == 4u && got[1] == 0x82u);
    /* S-blocks whose INF is not as Table 7.10 says: RESYNCH and ABORT with one, IFS with none or two. */
    CHECK(t1_raw(&t, 0x00u, 0xC0u, (const uint8_t *)"\x01", 1u, 0u, got) == 4u && got[1] == 0x82u);
    CHECK(t1_raw(&t, 0x00u, 0xC2u, (const uint8_t *)"\x01", 1u, 0u, got) == 4u && got[1] == 0x82u);
    CHECK(t1_raw(&t, 0x00u, 0xC1u, NULL, 0u, 0u, got) == 4u && got[1] == 0x82u);
    CHECK(t1_raw(&t, 0x00u, 0xC1u, (const uint8_t *)"\x20\x20", 2u, 0u, got) == 4u && got[1] == 0x82u);
    /* An R-block with INF. */
    CHECK(t1_raw(&t, 0x00u, 0x80u, (const uint8_t *)"\x00", 1u, 0u, got) == 4u && got[1] == 0x82u);
    /* Nothing of the sequence moved: the next I(0) is taken. */
    CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C022FE2"), 0x9000u);
}

/* Nothing, one octet, a cut header and a LEN that claims more than comes: no answer until the port's CWT cuts it, then '2'. */
static void test_cut_blocks(void)
{
    t1_terminal t;
    uint8_t send[URDOS_T1_BLOCK_MAX];

    t1_open(&t, 0u, NULL);
    CHECK_EQ_U(urdos_t1_cut(&t.t1, send, sizeof(send)), 0u);
    CHECK_EQ_U(urdos_t1_take(&t.t1, 0x00u, false, send, sizeof(send)), 0u);
    CHECK(urdos_t1_cut(&t.t1, send, sizeof(send)) == 4u && send[1] == 0x82u);
    CHECK_EQ_U(urdos_t1_take(&t.t1, 0x00u, false, send, sizeof(send)), 0u);
    CHECK_EQ_U(urdos_t1_take(&t.t1, 0x00u, false, send, sizeof(send)), 0u);
    CHECK(urdos_t1_cut(&t.t1, send, sizeof(send)) == 4u && send[1] == 0x82u);
    CHECK_EQ_U(urdos_t1_take(&t.t1, 0x00u, false, send, sizeof(send)), 0u);
    CHECK_EQ_U(urdos_t1_take(&t.t1, 0x00u, false, send, sizeof(send)), 0u);
    CHECK_EQ_U(urdos_t1_take(&t.t1, 0x0Au, false, send, sizeof(send)), 0u);
    CHECK_EQ_U(urdos_t1_take(&t.t1, 0x00u, true, send, sizeof(send)), 0u);
    CHECK(urdos_t1_cut(&t.t1, send, sizeof(send)) == 4u && send[1] == 0x81u);
    /* A send buffer under a block: nothing taken. */
    CHECK_EQ_U(urdos_t1_take(&t.t1, 0x00u, false, send, URDOS_T1_BLOCK_MAX - 1u), 0u);
    CHECK(urdos_t1_between(&t.t1));
    /* LEN 'FF' (RFU): its 259 octets taken, then '2' (TS 102 230-2 v17.5 clause 6.5.2.3.5.1.3 step 14). */
    CHECK(t1_raw(&t, 0x00u, 0x00u, NULL, 0xFFu, T1_LEN_FF, got) == 4u && got[1] == 0x82u && got[2] == 0u);
    CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C022FE2"), 0x9000u);
    /* Buffers too small to start with. */
    {
        urdos_t1 small;
        uint8_t a[URDOS_COMMAND_MAX];
        uint8_t r[URDOS_RESPONSE_MAX + 2u];

        CHECK(!urdos_t1_start(&small, &card, NULL, a, sizeof(a) - 1u, r, sizeof(r)));
        CHECK(!urdos_t1_start(&small, &card, NULL, a, sizeof(a), r, sizeof(r) - 1u));
        CHECK(!urdos_t1_start(&small, NULL, NULL, a, sizeof(a), r, sizeof(r)));
        CHECK(urdos_t1_start(&small, &card, NULL, a, sizeof(a), r, sizeof(r)));
        CHECK_EQ_U(urdos_t1_take(&small, 0u, false, NULL, 0u), 0u);
    }
}

/* Chaining both ways (clause 7.2.3.5) at every IFSD the card can be told, against the card's own answer at APDU level. */
static void test_chaining(void)
{
    t1_terminal t;
    uint8_t direct[URDOS_RESPONSE_MAX + 2u];
    size_t direct_len;
    unsigned ifsd;
    unsigned sw;

    fresh();
    CHECK_EQ_U(run_hex("00 28 00 01 08 30303030FFFFFFFF"), 0x9000u);
    CHECK_EQ_U(run_hex(TO_USIM), 0x9000u);
    CHECK_EQ_U(run_hex(PIN1), 0x9000u);
    CHECK_EQ_U(run_hex("00A4000C026F20"), 0x9000u);
    direct_len = urdos_card_apdu(&card, (const uint8_t *)"\x00\xB0\x00\x00\x00", 5u, direct, sizeof(direct));
    CHECK_EQ_U(direct_len, 258u);
    for (ifsd = 1u; ifsd <= 254u; ifsd = (ifsd < 40u) ? ifsd + 1u : ifsd + 31u) {
        t1_open(&t, 0u, NULL);
        CHECK_EQ_U(t1_ifs(&t, (uint8_t)ifsd), (uint8_t)ifsd);
        CHECK_EQ_U(t1_apdu_hex(&t, TO_USIM), 0x9000u);
        CHECK_EQ_U(t1_apdu_hex(&t, PIN1), 0x9000u);
        CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C026F20"), 0x9000u);
        sw = t1_apdu_hex(&t, "00B0000000");
        CHECK_EQ_U(sw, 0x9000u);
        CHECK(t.r_len == direct_len && memcmp(t.r, direct, direct_len) == 0);
        /* Every I-block of the chain at most IFSD, M set on all but the last (clause 7.2.3.5.1). */
        CHECK(t.largest_inf <= ifsd && t.chain_errors == 0u);
        CHECK_EQ_U(t.blocks_in, 3u * ((2u + ifsd - 1u) / ifsd) + (258u + ifsd - 1u) / ifsd);
    }
    /* A C-APDU in chained I-blocks: SELECT with 255 octets of 'FF' (TS 102 230-2 v17.5 clause 6.5.2.3.5.1.3 step 3). */
    for (ifsd = 1u; ifsd <= 254u; ifsd += 23u) {
        uint8_t apdu[5u + 255u];

        memset(apdu, 0xFF, sizeof(apdu));
        apdu[0] = 0x00u;
        apdu[1] = 0xA4u;
        apdu[2] = 0x00u;
        apdu[3] = 0x04u;
        apdu[4] = 0xFFu;
        t1_open(&t, 0u, NULL);
        t.out_size = (uint8_t)ifsd;
        sw = t1_apdu(&t, apdu, sizeof(apdu));
        /* Each R-block's N(R) is not the N(S) it acknowledges, and the last block brings the answer: an error of SELECT. */
        CHECK(t.chain_errors == 0u && t.acks == (sizeof(apdu) - 1u) / ifsd);
        CHECK(sw == 0x6A82u || sw == 0x6700u || sw == 0x6A87u || sw == 0x6A86u);
    }
}

static void test_retransmission(void)
{
    t1_terminal t;
    uint8_t first[URDOS_T1_BLOCK_MAX];
    size_t first_len;

    t1_open(&t, 0u, NULL);
    CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C022FE2"), 0x9000u);
    memcpy(first, t.last_in, t.last_in_len);
    first_len = t.last_in_len;
    /* Between APDUs an R-block, R(0) or R(1), has the last I-block again (TS 102 230-2 v17.5 clauses 6.5.2.3.4.1.3, 6.5.2.3.4.2.1.3). */
    CHECK(t1_raw(&t, 0x00u, 0x80u, NULL, 0u, 0u, got) == first_len && memcmp(got, first, first_len) == 0);
    CHECK(t1_raw(&t, 0x00u, 0x90u, NULL, 0u, 0u, got) == first_len && memcmp(got, first, first_len) == 0);
    CHECK(t1_raw(&t, 0x00u, 0x81u, NULL, 0u, 0u, got) == first_len && memcmp(got, first, first_len) == 0);
    /* Before any I-block of the card: its own R(0) (clause 7.2.3.4.1). */
    t1_open(&t, 0u, NULL);
    CHECK(t1_raw(&t, 0x00u, 0x80u, NULL, 0u, 0u, got) == 4u && got[1] == 0x80u);
    /* In a chain going out: R(N(S) of the block sent) again, the other the next; an R-block with an error, again. */
    t1_open(&t, 0u, NULL);
    CHECK_EQ_U(t1_ifs(&t, 32u), 32u);
    CHECK_EQ_U(t1_apdu_hex(&t, TO_USIM), 0x9000u);
    CHECK_EQ_U(t1_apdu_hex(&t, PIN1), 0x9000u);
    CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C026F20"), 0x9000u);
    CHECK(t1_send_only(&t, "00B0000000") == 36u && (t.last_in[1] & 0x20u) != 0u);
    memcpy(first, t.last_in, t.last_in_len);
    CHECK(t1_raw(&t, 0x00u, (uint8_t)(0x80u | ((t.card_ns ^ 1u) << 4)), NULL, 0u, 0u, got) == 36u && memcmp(got, first, 36u) == 0);
    CHECK(t1_raw(&t, 0x00u, (uint8_t)(0x81u | ((unsigned)t.card_ns << 4)), NULL, 0u, 0u, got) == 36u && memcmp(got, first, 36u) == 0);
    CHECK(t1_raw(&t, 0x00u, (uint8_t)(0x80u | ((unsigned)t.card_ns << 4)), NULL, 0u, 0u, got) == 36u && memcmp(got, first, 36u) != 0);
    /* An I-block while the card sends its chain: invalid. */
    CHECK(t1_raw(&t, 0x00u, 0x00u, (const uint8_t *)"\x00\xB0\x00\x00\x01", 5u, 0u, got) == 4u && got[1] == 0x82u);
    /* In a chain coming in: an R-block from the terminal has the card's R-block again. */
    t1_open(&t, 0u, NULL);
    CHECK(t1_raw(&t, 0x00u, 0x20u, (const uint8_t *)"\x00\xA4\x00\x04", 4u, 0u, got) == 4u && got[1] == 0x90u);
    CHECK(t1_raw(&t, 0x00u, 0x80u, NULL, 0u, 0u, got) == 4u && got[1] == 0x90u);
}

static void test_s_blocks(void)
{
    t1_terminal t;
    unsigned v;

    /* S(IFS request) for every value: 1 to 254 taken and echoed, 0 and 255 refused '2' (TS 102 230-2 v17.5 clause 6.5.2.3.1.2.3). */
    for (v = 0u; v <= 255u; v++) {
        uint8_t value = (uint8_t)v;
        size_t n;

        t1_open(&t, 0u, NULL);
        n = t1_raw(&t, 0x00u, 0xC1u, &value, 1u, 0u, got);
        if (v >= 1u && v <= 254u) {
            CHECK(n == 5u && got[1] == 0xE1u && got[2] == 1u && got[3] == value && t.t1.ifsd == value);
        } else {
            CHECK(n == 4u && got[1] == 0x82u && t.t1.ifsd == URDOS_T1_IFSD_DEFAULT);
        }
    }
    /* S(RESYNCH): its response without INF; N(S) and N(R) 0 again. */
    t1_open(&t, 0u, NULL);
    CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C022FE2"), 0x9000u);
    CHECK(t1_raw(&t, 0x00u, 0xC0u, NULL, 0u, 0u, got) == 4u && got[1] == 0xE0u && got[2] == 0u);
    t.terminal_ns = 0u;
    t.card_ns = 0u;
    CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C022FE2"), 0x9000u);
    CHECK_EQ_U(t.last_in[1] & 0x40u, 0u);
    /* S(ABORT) in the card's chain: its response without INF, the rest dropped; the next APDU is answered. */
    t1_open(&t, 0u, NULL);
    CHECK_EQ_U(t1_ifs(&t, 19u), 19u);
    CHECK_EQ_U(t1_apdu_hex(&t, TO_USIM), 0x9000u);
    CHECK_EQ_U(t1_apdu_hex(&t, PIN1), 0x9000u);
    CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C026F20"), 0x9000u);
    CHECK(t1_send_only(&t, "00B0000040") == 23u);
    CHECK(t1_raw(&t, 0x00u, 0xC2u, NULL, 0u, 0u, got) == 4u && got[1] == 0xE2u && got[2] == 0u);
    CHECK(urdos_t1_between(&t.t1));
    CHECK_EQ_U(t1_apdu_hex(&t, "00B0000001"), 0x9000u);
    /* S(ABORT) in the terminal's chain: the C-APDU dropped, the sequence as acknowledged. */
    t1_open(&t, 0u, NULL);
    CHECK(t1_raw(&t, 0x00u, 0x20u, (const uint8_t *)"\x00\xA4\x00\x0C", 4u, 0u, got) == 4u && got[1] == 0x90u);
    t.terminal_ns = 1u;
    CHECK(t1_raw(&t, 0x00u, 0xC2u, NULL, 0u, 0u, got) == 4u && got[1] == 0xE2u);
    CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C022FE2"), 0x9000u);
}

/* S(WTX request) while a command waits or runs (clause 7.2.3.3): the response held until S(WTX response). */
static void test_wtx(void)
{
    t1_terminal t;
    uint8_t send[URDOS_T1_BLOCK_MAX];
    size_t n;

    t1_open(&t, 0u, NULL);
    t.t1.hold_commands = true;
    CHECK_EQ_U(urdos_t1_wtx(&t.t1, 2u, send, sizeof(send)), 0u);
    CHECK_EQ_U(t1_raw(&t, 0x00u, 0x00u, (const uint8_t *)"\x00\xA4\x00\x0C\x02\x2F\xE2", 7u, 0u, got), 0u);
    CHECK(urdos_t1_ready(&t.t1) && !urdos_t1_running(&t.t1));
    CHECK_EQ_U(urdos_t1_wtx(&t.t1, 0u, send, sizeof(send)), 0u);
    n = urdos_t1_wtx(&t.t1, 2u, send, sizeof(send));
    CHECK(n == 5u && send[1] == 0xC3u && send[2] == 1u && send[3] == 2u && urdos_t1_lrc(send, 5u) == 0u);
    /* One at a time. */
    CHECK_EQ_U(urdos_t1_wtx(&t.t1, 3u, send, sizeof(send)), 0u);
    /* An S(WTX response) with another multiplier, and any other block: the request again. */
    CHECK(t1_raw(&t, 0x00u, 0xE3u, (const uint8_t *)"\x03", 1u, 0u, got) == 5u && memcmp(got, send, 5u) == 0);
    CHECK(t1_raw(&t, 0x00u, 0x80u, NULL, 0u, 0u, got) == 5u && memcmp(got, send, 5u) == 0);
    CHECK_EQ_U(t1_raw(&t, 0x00u, 0xE3u, (const uint8_t *)"\x02", 1u, 0u, got), 0u);
    n = urdos_t1_run(&t.t1, got, sizeof(got));
    CHECK(n == 6u && got[1] == 0x00u && got[3] == 0x90u && got[4] == 0x00u);
    CHECK_EQ_U(urdos_t1_run(&t.t1, got, sizeof(got)), 0u);
    /* The request before the run, its response after: the block is held, then sent. */
    t.card_ns = 1u;
    t.terminal_ns = 1u;
    CHECK_EQ_U(t1_raw(&t, 0x00u, 0x40u, (const uint8_t *)"\x00\xA4\x00\x0C\x02\x2F\xE2", 7u, 0u, got), 0u);
    CHECK(urdos_t1_wtx(&t.t1, 7u, send, sizeof(send)) == 5u);
    CHECK_EQ_U(urdos_t1_run(&t.t1, got, sizeof(got)), 0u);
    CHECK(!urdos_t1_between(&t.t1));
    /* While held, an invalid block brings the request again, not the held block. */
    CHECK(t1_raw(&t, 0x00u, 0x83u, NULL, 0u, 0u, got) == 5u && got[1] == 0xC3u && got[3] == 7u);
    n = t1_raw(&t, 0x00u, 0xE3u, (const uint8_t *)"\x07", 1u, 0u, got);
    CHECK(n == 6u && got[1] == 0x40u && got[3] == 0x90u);
    CHECK(urdos_t1_between(&t.t1));
}

/* A C-APDU longer than the port's buffer: taken whole and answered '67 00'. */
static void test_overrun(void)
{
    t1_terminal t;
    uint8_t apdu[600];

    memset(apdu, 0x11, sizeof(apdu));
    apdu[0] = 0x00u;
    apdu[1] = 0xD6u;
    apdu[2] = 0x00u;
    apdu[3] = 0x00u;
    apdu[4] = 0x00u;
    apdu[5] = 0x02u;
    apdu[6] = 0x51u;
    t1_open(&t, T1_SMALL_BUFFERS, NULL);
    CHECK_EQ_U(t1_apdu(&t, apdu, 7u + 0x251u), 0x6700u);
    CHECK(t.chain_errors == 0u);
    CHECK_EQ_U(t1_apdu_hex(&t, "00A4000C022FE2"), 0x9000u);
}

void test_iso_t1(void);
void test_iso_t1(void)
{
    test_atr_offers_t1();
    test_pps();
    test_frames();
    test_cut_blocks();
    test_chaining();
    test_retransmission();
    test_s_blocks();
    test_wtx();
    test_overrun();
}
