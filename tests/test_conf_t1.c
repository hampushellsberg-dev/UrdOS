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
 * UrdOS tests: the procedures of ETSI TS 102 230-2 v17.5 that T = 1 and the LSIs make runnable, step by step with their
 * clause and step numbers: clause 6.5.2.3 (T = 1's block layer, pages 78 to 86), clause 6.5.3.2 (the APDU over T = 1,
 * pages 90 to 92), clause 6.9.1.7.6 (SEARCH RECORD over T = 1, page 138) and clause 6.9.1.19 (MANAGE LSI, pages 151 to
 * 157). "The tests in this clause assume that the T = 1 protocol is the first indicated protocol for the UICC. If the
 * UICC under test supports T = 1 but it is not the first indicated protocol, then each test shall be extended to
 * configure the UICC to employ the T = 1 protocol, e.g. via the PPS mechanism" (clause 6.5.2.3.1.1): every reset here is
 * followed by a PPS to T = 1 at (512, 16). What a step measures on the line (CWT, BGT, BWT) is the board's.
 *
 * Where the reference image lacks the file a procedure names, the nearest is used and named: EF_LF_1 ('6F0B', four
 * records of 20 octets) for EF_LINEARFIXED with records of at least 31 or 33 octets, read with an IFSD below its
 * record so that it chains; the USIM's '6F20' (300 octets, transparent) where a response over 32 octets is wanted.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "t1_terminal.h"
#include "urdos/atr.h"
#include "urdos/iso_t0.h"
#include "urdos/iso_t1.h"
#include "urdos/lsi.h"

#define USIM "A0000000871002FF49FF0589"
#define PIN1 "30303030FFFFFFFF"

static t1_terminal t;
static uint8_t got[URDOS_T1_BLOCK_MAX];
static urdos_t0 t0;
static urdos_lsi lsi;

/* The ATR, then PPS0 '11' (T = 1) with PPS1 '95' and the PPS2 given (none: 0), echoed; T = 1 begins. */
static void reset_to(bool t1_protocol, uint8_t pps2, urdos_lsi *base)
{
    static uint8_t answer[URDOS_T0_SEND_MAX];
    uint8_t atr[URDOS_ATR_MAX];
    uint8_t request[6];
    size_t n = 0u;
    size_t i;
    size_t len;
    bool speed = false;
    uint8_t x = 0u;

    urdos_card_power_off(&card);
    (void)urdos_t0_atr_first(&t0, &card, true, atr, sizeof(atr));
    t0.lsi = base;
    urdos_t0_start(&t0);
    request[n++] = 0xFFu;
    request[n++] = (uint8_t)((t1_protocol ? 0x01u : 0x00u) | 0x10u | (pps2 != 0u ? 0x20u : 0x00u));
    request[n++] = 0x95u;
    if (pps2 != 0u) {
        request[n++] = pps2;
    }
    for (i = 0u; i < n; i++) {
        x ^= request[i];
    }
    request[n++] = x;
    len = 0u;
    for (i = 0u; i < n; i++) {
        len = urdos_t0_take(&t0, request[i], answer, sizeof(answer), &speed);
    }
    /* The PPS response indicates support for the parameters asked (clause 6.4.3.3 step 3; 6.9.1.19 steps 3 and 4). */
    CHECK(len == n && memcmp(answer, request, n) == 0 && speed);
    if (t1_protocol) {
        t1_begin(&t, &card, 0u, base);
    }
}

static void reset_t1(void)
{
    fresh();
    /* PIN 1 enabled, as tests/test_conf_files.c has it for the procedures that verify it (clause 4.5.4). */
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000u);
    card.interfaces = URDOS_ATR_T1;
    reset_to(true, 0u, NULL);
}

static unsigned apdu(const char *hex)
{
    return t1_apdu_hex(&t, hex);
}

static bool r_is(const char *hex)
{
    uint8_t want[URDOS_RESPONSE_MAX + 2u];
    size_t n = hex_bytes(hex, want, sizeof(want));

    return n == t.r_len && memcmp(want, t.r, n) == 0;
}

/* An R-block of the card: N(R) and the code of Table 7.7, no INF. */
static bool r_block(size_t n, uint8_t nr, uint8_t code)
{
    return n == 4u && got[0] == 0x00u && got[1] == (uint8_t)(0x80u | (uint8_t)(nr << 4) | code) && got[2] == 0u && urdos_t1_lrc(got, 4u) == 0u;
}

/* clause 6.5.2.3.1.2.3, Information field size */
static void information_field_size(void)
{
    unsigned i;

    /* Steps 1 to 6: reset; SELECT the application; SELECT EF_LINEARFIXED ('6F20' named); VERIFY; READ 33 octets. */
    reset_t1();
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U(apdu("00A4000C026F20"), 0x9000u);
    CHECK_EQ_U(apdu("0020000108" PIN1), 0x9000u);
    t.largest_inf = 0u;
    CHECK_EQ_U(apdu("00B0000021"), 0x9000u);
    /* Step 6: chained I-blocks whose INF fields are at most IFSD, 32 octets (RQ07_0217). */
    CHECK(t.r_len == 35u && t.largest_inf == 32u && t.chain_errors == 0u);
    for (i = 0u; i < 33u; i++) {
        CHECK_EQ_U(t.r[i], i);
    }
    /* Steps 7 to 9: reset; S(IFS request) for 255; an R-block with '2', other errors. */
    reset_t1();
    {
        uint8_t v = 255u;

        CHECK(r_block(t1_raw(&t, 0x00u, 0xC1u, &v, 1u, 0u, got), 0u, 0x02u));
    }
    /* Steps 10 to 16: reset; IFS 254; the application, the EF, the PIN; the record in one block or more. */
    reset_t1();
    CHECK_EQ_U(t1_ifs(&t, 254u), 254u);
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U(apdu("00A4000C026F20"), 0x9000u);
    CHECK_EQ_U(apdu("0020000108" PIN1), 0x9000u);
    CHECK_EQ_U(apdu("00B0000021"), 0x9000u);
    CHECK(t.r_len == 35u && t.chain_errors == 0u);
}

/* clause 6.5.2.3.1.3.3 CWI and 6.5.2.3.1.7.3 EDC: the first TB for T = 1 has CWI 0 to 5; a first TC for T = 1 would be '00'. */
static void atr_for_t1(void)
{
    uint8_t atr[URDOS_ATR_MAX];
    size_t n;
    size_t at = 2u;
    uint8_t y;
    unsigned round = 1u;
    uint8_t protocol = 0u;
    bool tb_t1 = false;
    bool tc_t1 = false;

    fresh();
    card.interfaces = URDOS_ATR_T1;
    n = urdos_card_atr(&card, atr, sizeof(atr));
    y = atr[1] >> 4;
    /* The interface bytes as ISO/IEC 7816-3 chains them: TAi TBi TCi TDi by the high nibble of the TD before. */
    for (;;) {
        bool for_t1 = round >= 3u && protocol == 1u;

        if ((y & 0x01u) != 0u) {
            at++;
        }
        if ((y & 0x02u) != 0u) {
            if (for_t1 && !tb_t1) {
                tb_t1 = true;
                CHECK((atr[at] & 0x0Fu) <= 5u); /* RQ07_0218 */
            }
            at++;
        }
        if ((y & 0x04u) != 0u) {
            if (for_t1 && !tc_t1) {
                tc_t1 = true;
                CHECK_EQ_U(atr[at], 0u); /* RQ07_0220 */
            }
            at++;
        }
        if ((y & 0x08u) == 0u || at >= n) {
            break;
        }
        y = atr[at] >> 4;
        protocol = atr[at] & 0x0Fu;
        at++;
        round++;
    }
    CHECK(tb_t1 && !tc_t1);
}

/* clause 6.5.2.3.2.1.3, Node address byte (EF_LINEARFIXED: EF_LF_1 named) */
static void node_address(void)
{
    static const uint8_t select_lf[] = { 0x00, 0xA4, 0x00, 0x0C, 0x02, 0x6F, 0x0B };
    static const uint8_t nads[] = { 0x01u, 0x10u, 0x11u };
    unsigned i;

    reset_t1();
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    /* Steps 3 and 4: SAD = DAD = 0; an I-block with both 0 (RQ07_0222). */
    CHECK_EQ_U(apdu("00A4000C026F0B"), 0x9000u);
    CHECK_EQ_U(t.last_in[0], 0x00u);
    /* Steps 5 to 10: SAD 1 DAD 0, SAD 0 DAD 1, SAD 1 DAD 1: an R-block with N(R) the next expected. */
    for (i = 0u; i < sizeof(nads); i++) {
        size_t n = t1_raw(&t, nads[i], (uint8_t)(t.terminal_ns << 6), select_lf, sizeof(select_lf), 0u, got);

        CHECK(n == 4u && (got[1] & 0xC0u) == 0x80u && ((got[1] >> 4) & 1u) == t.terminal_ns);
    }
}

/* clause 6.5.2.3.2.3.3, Length; clause 6.5.2.3.2.5.3, Epilogue field */
static void length_and_epilogue(void)
{
    static const uint8_t terminate[] = { 0x00, 0xA4, 0x04, 0x4C, 0x0C, 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89 };

    reset_t1();
    CHECK_EQ_U(t1_ifs(&t, 254u), 254u);
    /* 6.5.2.3.2.3.3 step 3: the I-block's LEN is the length of the response (RQ07_0224). */
    CHECK_EQ_U(apdu("00A40404" "0C" USIM "00"), 0x9000u);
    CHECK(t.last_in_len == 4u + t.last_in[2] && t.last_in[2] == t.r_len);
    /* 6.5.2.3.2.5.3 step 3: one EDC octet, an LRC, right for the block. */
    CHECK_EQ_U(urdos_t1_lrc(t.last_in, t.last_in_len), 0u);
    /* Steps 4 and 5: SELECT to terminate the application with an invalid EDC: R(N), N the next expected, '1' (RQ07_0227). */
    CHECK(r_block(t1_raw(&t, 0x00u, (uint8_t)(t.terminal_ns << 6), terminate, sizeof(terminate), T1_BAD_EDC, got), t.terminal_ns, 0x01u));
}

/* clause 6.5.2.3.2.4.3, Information field */
static void information_field(void)
{
    static const uint8_t select_lf[] = { 0x00, 0xA4, 0x00, 0x0C, 0x02, 0x6F, 0x0B };
    size_t n;

    /* Steps 1 to 4: reset; the application; EF_LINEARFIXED with an invalid EDC: R-block '1', no INF (RQ07_0224, 0225, 0249). */
    reset_t1();
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    CHECK(r_block(t1_raw(&t, 0x00u, (uint8_t)(t.terminal_ns << 6), select_lf, sizeof(select_lf), T1_BAD_EDC, got), t.terminal_ns, 0x01u));
    /* Step 5: the SELECT again. */
    CHECK_EQ_U(apdu("00A4000C026F0B"), 0x9000u);
    /* Steps 6 to 9: reset; IFS 254: its response's INF present, 254; the application. */
    reset_t1();
    CHECK_EQ_U(t1_ifs(&t, 254u), 254u);
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    /* Steps 10 to 14: reset; the application; RESYNCH: its response without INF; SELECT EF_LINEARFIXED. */
    reset_t1();
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    n = t1_raw(&t, 0x00u, 0xC0u, NULL, 0u, 0u, got);
    CHECK(n == 4u && got[1] == 0xE0u && got[2] == 0u);
    t.terminal_ns = 0u;
    t.card_ns = 0u;
    CHECK_EQ_U(apdu("00A4000C026F0B"), 0x9000u);
    /* Steps 15 to 21: reset; the application; the EF; IFSD the record length less one (19); READ RECORD 1; ABORT after the first block. */
    reset_t1();
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U(apdu("0020000108" PIN1), 0x9000u);
    CHECK_EQ_U(apdu("00A4000C026F0B"), 0x9000u);
    CHECK_EQ_U(t1_ifs(&t, 19u), 19u);
    CHECK(t1_send_only(&t, "00B2010414") == 23u && (t.last_in[1] & 0x20u) != 0u);
    n = t1_raw(&t, 0x00u, 0xC2u, NULL, 0u, 0u, got);
    CHECK(n == 4u && got[1] == 0xE2u && got[2] == 0u);
    /* Steps 22 and 23: IFS 32; the application again. */
    CHECK_EQ_U(t1_ifs(&t, 32u), 32u);
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
}

/* clause 6.5.2.3.3.3, Error free operation */
static void error_free_operation(void)
{
    uint8_t big[5u + 255u];
    uint8_t ns_before;
    size_t n;

    reset_t1();
    /* Steps 2 and 3: IFS 254 (RQ07_0229). */
    CHECK_EQ_U(t1_ifs(&t, 254u), 254u);
    /* Steps 4 and 5: the application's SELECT; the first I-block of the response I(0, M) (RQ07_0230). */
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U((t.last_in[1] >> 6) & 1u, 0u);
    ns_before = (uint8_t)((t.last_in[1] >> 6) & 1u);
    /* Steps 6 and 7: SELECT EF_LINEARFIXED: its first I-block's N(S) not the one before. */
    CHECK_EQ_U(apdu("00A4000C026F0B"), 0x9000u);
    CHECK(((t.last_in[1] >> 6) & 1u) != ns_before);
    /* Steps 8 and 9: SELECT with a file ID of 255 'FF' over two chained I-blocks: R(Nr(R)), Ns(S) not Nr(R) (RQ07_0231). */
    memset(big, 0xFF, sizeof(big));
    big[0] = 0x00u;
    big[1] = 0xA4u;
    big[2] = 0x00u;
    big[3] = 0x0Cu;
    big[4] = 0xFFu;
    n = t1_raw(&t, 0x00u, (uint8_t)(((unsigned)t.terminal_ns << 6) | 0x20u), big, 254u, 0u, got);
    CHECK(n == 4u && (got[1] & 0xEFu) == 0x80u && ((got[1] >> 4) & 1u) != t.terminal_ns);
}

/* clause 6.5.2.3.4.1.3, Protocol initialization (EF_TRANSPARENT of 9 octets: EF.IMSI '6F07') */
static void protocol_initialization(void)
{
    static const uint8_t select_usim[] = { 0x00, 0xA4, 0x04, 0x04, 0x0C, 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89, 0x00 };
    uint8_t first[URDOS_T1_BLOCK_MAX];
    size_t first_len;
    size_t n;

    /* Steps 1 to 6: reset; the application's SELECT; R(0) twice: the I-block of its response each time (RQ07_0236). */
    reset_t1();
    CHECK_EQ_U(t1_apdu(&t, select_usim, sizeof(select_usim)), 0x9000u);
    memcpy(first, t.last_in, t.last_in_len);
    first_len = t.last_in_len;
    CHECK(t1_raw(&t, 0x00u, 0x80u, NULL, 0u, 0u, got) == first_len && memcmp(got, first, first_len) == 0);
    CHECK(t1_raw(&t, 0x00u, 0x80u, NULL, 0u, 0u, got) == first_len && memcmp(got, first, first_len) == 0);
    /* Steps 7 to 9: reset; the SELECT with an invalid EDC: R(0) with '1' (RQ07_0237). */
    reset_t1();
    CHECK(r_block(t1_raw(&t, 0x00u, 0x00u, select_usim, sizeof(select_usim), T1_BAD_EDC, got), 0u, 0x01u));
    /* Steps 10 to 15: the SELECT again; SELECT EF_TRANSPARENT; R(0) twice: the last I-block again (RQ07_0238). */
    CHECK_EQ_U(t1_apdu(&t, select_usim, sizeof(select_usim)), 0x9000u);
    CHECK_EQ_U(apdu("00A40004026F07"), 0x9000u);
    memcpy(first, t.last_in, t.last_in_len);
    first_len = t.last_in_len;
    CHECK(t1_raw(&t, 0x00u, 0x80u, NULL, 0u, 0u, got) == first_len && memcmp(got, first, first_len) == 0);
    CHECK(t1_raw(&t, 0x00u, 0x80u, NULL, 0u, 0u, got) == first_len && memcmp(got, first, first_len) == 0);
    /* Steps 16 and 17: S(RESYNCH request), S(RESYNCH response). */
    n = t1_raw(&t, 0x00u, 0xC0u, NULL, 0u, 0u, got);
    CHECK(n == 4u && got[1] == 0xE0u);
    t.terminal_ns = 0u;
    t.card_ns = 0u;
    /* Steps 18 to 20: VERIFY; READ BINARY: the content of EF_TRANSPARENT. */
    CHECK_EQ_U(apdu("0020000108" PIN1), 0x9000u);
    CHECK_EQ_U(apdu("00B0000009"), 0x9000u);
    CHECK(r_is("0809101010325476989000"));
}

/* clause 6.5.2.3.4.2.1.3, Sending invalid blocks to the UICC */
static void invalid_blocks(void)
{
    uint8_t last[URDOS_T1_BLOCK_MAX];
    size_t last_len;
    size_t n;

    /* Steps 1 to 6: reset; SELECT; R(N(R)) with N(R) the N(S) of the card's last I-block, twice: that block again (RQ07_0239, 0240). */
    reset_t1();
    CHECK_EQ_U(apdu("00A40404" "0C" USIM "00"), 0x9000u);
    memcpy(last, t.last_in, t.last_in_len);
    last_len = t.last_in_len;
    n = t1_raw(&t, 0x00u, (uint8_t)(0x80u | (((last[1] >> 6) & 1u) << 4)), NULL, 0u, 0u, got);
    CHECK(n == last_len && memcmp(got, last, n) == 0);
    n = t1_raw(&t, 0x00u, (uint8_t)(0x80u | (((last[1] >> 6) & 1u) << 4)), NULL, 0u, 0u, got);
    CHECK(n == last_len && memcmp(got, last, n) == 0);
    /* Steps 7 to 11: reset; IFS 254 twice: the S(IFS response) again with 254 (RQ07_0242); the application. */
    reset_t1();
    CHECK_EQ_U(t1_ifs(&t, 254u), 254u);
    CHECK_EQ_U(t1_ifs(&t, 254u), 254u);
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
}

/* clause 6.5.2.3.5.1.3, Chaining (EF_LINEARFIXED of 31 octets or more: '6F20' named) */
static void chaining(void)
{
    uint8_t big[5u + 255u];
    unsigned sw;
    size_t n;

    memset(big, 0xFF, sizeof(big));
    big[0] = 0x00u;
    big[1] = 0xA4u;
    big[2] = 0x00u;
    big[3] = 0x0Cu;
    big[4] = 0xFFu;
    /* Steps 1 to 4: SELECT with 255 'FF' over chained blocks: R(Nr(R)) for each, the last an application error (RQ07_0245). */
    reset_t1();
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    t.out_size = 128u;
    sw = t1_apdu(&t, big, sizeof(big));
    CHECK(t.acks == 2u && t.chain_errors == 0u && sw != 0u && sw != 0x9000u && (sw >> 8) != 0x61u);
    /* Steps 5 to 10: reset; the application; VERIFY; the EF; 31 octets in chained I-blocks of at most 32 (RQ07_0246). */
    reset_t1();
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U(apdu("0020000108" PIN1), 0x9000u);
    CHECK_EQ_U(apdu("00A4000C026F20"), 0x9000u);
    t.largest_inf = 0u;
    CHECK_EQ_U(apdu("00B000001F"), 0x9000u);
    CHECK(t.r_len == 33u && t.largest_inf == 32u && t.blocks_in >= 2u);
    /* Steps 11 to 14: reset; the application; SELECT with an INF of 255: R(N), N the next expected, '2' (RQ07_0247). */
    reset_t1();
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    n = t1_raw(&t, 0x00u, (uint8_t)(t.terminal_ns << 6), big, 0xFFu, 0u, got);
    CHECK(r_block(n, t.terminal_ns, 0x02u));
}

/* clause 6.5.3.2, the four cases of an APDU over T = 1 */
static void transport_cases(void)
{
    unsigned sw;

    /* 6.5.3.2.2.3 Case 1: VERIFY with an empty data field: '63 CX' (RQ07_0320, 0321); a wrong P2: '6B 00' or '6A 86'. */
    reset_t1();
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U(apdu("00200001") & 0xFFF0u, 0x63C0u);
    CHECK(t.r_len == 2u);
    sw = apdu("002000FF");
    CHECK(sw == 0x6B00u || sw == 0x6A86u);
    /* 6.5.3.2.3.3 Case 2: READ BINARY of 11 octets of EF_TRANSPARENT (EF_TRANS_1 '6F0A'), the string and '90 00' (RQ07_0323). */
    reset_t1();
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U(apdu("00A4000C026F0A"), 0x9000u);
    CHECK_EQ_U(apdu("0020000108" PIN1), 0x9000u);
    CHECK_EQ_U(apdu("00B000000B"), 0x9000u);
    CHECK(r_is("A1A2A3A4A5A6A7A8A900009000"));
    sw = apdu("00B000FF0B");
    CHECK(sw == 0x6B00u || sw == 0x6A86u);
    /* 6.5.3.2.4.3 Case 3: UPDATE BINARY, '90 00' (RQ07_0324); with a wrong P2, '6B 00' or '6A 86'; then the content again. */
    CHECK_EQ_U(apdu("00D600000B112233445566778899 0011"), 0x9000u);
    CHECK(t.r_len == 2u);
    sw = apdu("00D600FF0B1122334455667788990011");
    CHECK(sw == 0x6B00u || sw == 0x6A86u);
    CHECK_EQ_U(apdu("00D600000BA1A2A3A4A5A6A7A8A90000"), 0x9000u);
    /* 6.5.3.2.5.3 Case 4: SELECT with P2 '04': the FCP and '90 00' (RQ07_0324, 0325); an undefined P1 '0A': '6B 00' or '6A 86'. */
    reset_t1();
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U(apdu("00A40004026F0700"), 0x9000u);
    CHECK(t.r_len > 2u && t.r[0] == 0x62u && t.r[1] == t.r_len - 4u);
    sw = apdu("00A40A04026F0700");
    CHECK(sw == 0x6B00u || sw == 0x6A86u);
}

/* clause 6.9.1.7.6, SEARCH RECORD test procedure 4 (only for T = 1); EF_LINEARFIXED: EF_LF_1 '6F0B' */
static void search_record_t1(void)
{
    unsigned sw;

    reset_t1();
    CHECK_EQ_U(apdu("00A4040C0C" USIM), 0x9000u);
    CHECK_EQ_U(apdu("00A4000C026F0B"), 0x9000u);
    CHECK_EQ_U(apdu("0020000108" PIN1), 0x9000u);
    /* Steps 5 and 6: an empty Le: no response data, '90 00' (RQ11_01146). */
    CHECK_EQ_U(apdu("00A2010404A0A1A2B0"), 0x9000u);
    CHECK(t.r_len == 2u);
    /* Steps 7 and 8: 'A0 A2 A3 A4' with Le '01': no data; '90 00' or '62 82'. */
    sw = apdu("00A2010404A0A2A3A401");
    CHECK((sw == 0x9000u || sw == 0x6282u) && t.r_len == 2u);
    /* Steps 9 and 10: Le '01': '01' and '90 00'. */
    CHECK_EQ_U(apdu("00A2010404A0A1A2B001"), 0x9000u);
    CHECK(r_is("019000"));
    /* Steps 11 and 12: Le '04': '01 02 03 04' and '90 00'. */
    CHECK_EQ_U(apdu("00A2010404A0A1A2B004"), 0x9000u);
    CHECK(r_is("010203049000"));
}

/* ---- clause 6.9.1.19, MANAGE LSI: T = 0 through the character layer, T = 1 through the block layer ---- */

/* T = 0: the header, data under the ACK, '61 XX' and '6C XX' handled as the terminal's transport layer does (clause 7.3.1). */
static unsigned t0_apdu(const char *hex, uint8_t *data_out, size_t *data_len)
{
    static uint8_t send[URDOS_T0_SEND_MAX];
    uint8_t a[URDOS_COMMAND_MAX];
    size_t len = hex_bytes(hex, a, sizeof(a));
    size_t n = 0u;
    size_t i;
    unsigned rounds;
    bool speed;

    *data_len = 0u;
    for (rounds = 0u; rounds < 4u; rounds++) {
        for (i = 0u; i < 5u; i++) {
            n = urdos_t0_take(&t0, (i < len) ? a[i] : 0u, send, sizeof(send), &speed);
        }
        if (n == 1u && send[0] == a[1] && len > 5u) {
            for (i = 5u; i < len && i < 5u + a[4]; i++) {
                n = urdos_t0_take(&t0, a[i], send, sizeof(send), &speed);
            }
        }
        if (n >= 3u && send[0] == a[1]) {
            /* ACK, data, SW1 SW2. */
            memcpy(&data_out[*data_len], &send[1], n - 3u);
            *data_len += n - 3u;
            memmove(send, &send[n - 2u], 2u);
            n = 2u;
        }
        if (n != 2u) {
            return 0u;
        }
        if (send[0] == 0x61u) {
            const char *get = "00C0000000";

            len = hex_bytes(get, a, sizeof(a));
            a[4] = send[1];
            continue;
        }
        if (send[0] == 0x6Cu) {
            a[4] = send[1];
            continue;
        }
        return (unsigned)((send[0] << 8) | send[1]);
    }
    return 0u;
}

static void lse_base(unsigned lses_count)
{
    urdos_card *lses[2];

    fresh();
    card.interfaces = URDOS_ATR_T1;
    lses[0] = &card;
    if (lses_count > 1u) {
        lses[1] = t1_second_lse();
    }
    CHECK(urdos_lsi_init(&lsi, lses, (uint8_t)lses_count));
}

/* The options of clause 6.9.1.19's procedures: T = 0, T = 1, T = 1 with the NAD. */
enum { ON_T0 = 0, ON_T1, ON_T1_NAD };

/* Steps 1 to 4 of each procedure: reset, the ATR indicates LSIs (RQ06_0309), a PPS with PPS2 indicating LSI usage (RQ06_0403). */
static void lsi_session(unsigned option, unsigned lses_count)
{
    uint8_t atr[URDOS_ATR_MAX];
    size_t n;

    lse_base(lses_count);
    n = urdos_card_atr(&card, atr, sizeof(atr));
    CHECK(n > 7u && atr[9] == 0x81u);
    reset_to(option != ON_T0, 0x81u, &lsi);
    CHECK(lsi.used && lsi.t1 == (option != ON_T0));
}

/* One MANAGE LSI or other command on the option's protocol; its data in d, its status. */
static unsigned on(unsigned option, uint8_t nad_lsi, const char *hex, uint8_t *d, size_t *dlen)
{
    unsigned sw;

    if (option == ON_T0) {
        return t0_apdu(hex, d, dlen);
    }
    t.nad = (option == ON_T1_NAD) ? (uint8_t)(((urdos_lsi_nad_of(nad_lsi) & 0x07u) << 4) | ((urdos_lsi_nad_of(nad_lsi) >> 4) & 0x07u)) : 0u;
    sw = apdu(hex);
    *dlen = (t.r_len >= 2u) ? t.r_len - 2u : 0u;
    memcpy(d, t.r, *dlen);
    return sw;
}

static bool data_eq(const uint8_t *d, size_t dlen, const char *hex)
{
    uint8_t want[64];
    size_t n = hex_bytes(hex, want, sizeof(want));

    return n == dlen && memcmp(want, d, n) == 0;
}

static void manage_lsi_procedures(void)
{
    uint8_t d[URDOS_RESPONSE_MAX];
    size_t dlen;
    unsigned option;
    unsigned yy;

    /* 6.9.1.19.3 test procedure 1, with LSI#_ADDITIONAL_LOGICAL_UICC = 1 (two LSEs), every option. */
    for (option = ON_T0; option <= ON_T1_NAD; option++) {
        lsi_session(option, 2u);
        /* Steps 5 and 6: configure '80 01 1F' ('81 01 01' with the NAD): '80 01 XX' ('81 01 01'), '90 00'. */
        CHECK_EQ_U(on(option, 0u, option == ON_T1_NAD ? "807C040006 80011F 810101 00" : "807C040003 80011F 00", d, &dlen), 0x9000u);
        CHECK(data_eq(d, dlen, option == ON_T1_NAD ? "800101810101" : (option == ON_T1 ? "800101810101" : "800101")));
        /* Steps 7 and 8: reset LSE 1 (on LSI 1 with the NAD): '90 00' with an ATR TLV (RQ11_01153). */
        CHECK_EQ_U(on(option, 1u, "807C010100", d, &dlen), 0x9000u);
        CHECK(dlen > 2u && d[0] == 0x80u && d[1] == dlen - 2u);
        /* Steps 9 and 10: on LSI 1, SELECT MF: '90 00'. */
        CHECK_EQ_U(on(option, 1u, "00A4000C023F00", d, &dlen), 0x9000u);
        CHECK_EQ_U(lsi.last, 1u);
    }
    /* 6.9.1.19.4 procedure 2 (T = 1, NAD, one LSI): '80 01 00 81 01 01' both ways; reset LSI 00 (RQ11_01154 to 01162). */
    lsi_session(ON_T1_NAD, 1u);
    CHECK_EQ_U(on(ON_T1_NAD, 0u, "807C040006800100810101 00", d, &dlen), 0x9000u);
    CHECK(data_eq(d, dlen, "800100810101") && lsi.nad);
    CHECK_EQ_U(on(ON_T1_NAD, 0u, "807C010000", d, &dlen), 0x9000u);
    CHECK(dlen > 2u && d[0] == 0x80u);
    /* 6.9.1.19.5 procedure 3 (T = 1, NAD, 32 LSIs): '80 01 XX 81 01 01', then reset each LSI 00 to XX (two LSEs here). */
    lsi_session(ON_T1_NAD, 2u);
    CHECK_EQ_U(on(ON_T1_NAD, 0u, "807C04000680011F810101 00", d, &dlen), 0x9000u);
    CHECK(data_eq(d, dlen, "800101810101"));
    for (yy = 0u; yy <= 1u; yy++) {
        char hex[16];

        sprintf(hex, "807C01%02X00", yy);
        CHECK_EQ_U(on(ON_T1_NAD, (uint8_t)yy, hex, d, &dlen), 0x9000u);
        CHECK(dlen > 2u && d[0] == 0x80u);
    }
    /* 6.9.1.19.6 and 6.9.1.19.7, procedures 4 and 5 (T = 0, T = 1; no NAD): '81 01 00' sent, '80 01 XX' or with '81 01 00'. */
    for (option = ON_T0; option <= ON_T1; option++) {
        for (yy = 0u; yy < 2u; yy++) {
            unsigned k;

            lsi_session(option, yy == 0u ? 1u : 2u);
            CHECK_EQ_U(on(option, 0u, yy == 0u ? "807C040006800100810100 00" : "807C04000680011F810100 00", d, &dlen), 0x9000u);
            CHECK(data_eq(d, dlen, yy == 0u ? "800100810100" : "800101810100") && !lsi.nad);
            for (k = 0u; k <= yy; k++) {
                char hex[16];

                sprintf(hex, "807C01%02X00", k);
                CHECK_EQ_U(on(option, 0u, hex, d, &dlen), 0x9000u);
                CHECK(dlen > 2u && d[0] == 0x80u);
            }
        }
    }
    /* 6.9.1.19.8 and 6.9.1.19.9, procedures 6 and 7 (T = 0; no options TLV, no NAD): '80 01 XX'. */
    for (yy = 0u; yy < 2u; yy++) {
        lsi_session(ON_T0, yy == 0u ? 1u : 2u);
        CHECK_EQ_U(on(ON_T0, 0u, yy == 0u ? "807C040003800100" : "807C04000380011F", d, &dlen), 0x9000u);
        CHECK(data_eq(d, dlen, yy == 0u ? "800100" : "800101"));
        CHECK_EQ_U(on(ON_T0, 0u, "807C010000", d, &dlen), 0x9000u);
    }
    /* 6.9.1.19.10 and 6.9.1.19.11, procedures 8 and 9 (T = 1 with the NAD the UICC supports; no options TLV): '81 01 01'. */
    for (yy = 0u; yy < 2u; yy++) {
        lsi_session(ON_T1, yy == 0u ? 1u : 2u);
        CHECK_EQ_U(on(ON_T1, 0u, yy == 0u ? "807C04000380010000" : "807C04000380011F00", d, &dlen), 0x9000u);
        CHECK(data_eq(d, dlen, yy == 0u ? "800100810101" : "800101810101"));
        CHECK_EQ_U(on(ON_T1, 0u, "807C010000", d, &dlen), 0x9000u);
        CHECK(dlen > 2u && d[0] == 0x80u);
    }
    /* 6.9.1.19.14 procedure 12 (T = 0, T = 1 without NAD): configure '80 01 01'; reset LSI 01; select LSI 01: '90 00'. */
    for (option = ON_T0; option <= ON_T1; option++) {
        lsi_session(option, 2u);
        CHECK_EQ_U(on(option, 0u, option == ON_T0 ? "807C040003800101" : "807C04000380010100", d, &dlen), 0x9000u);
        CHECK(d[0] == 0x80u && d[1] == 0x01u && d[2] == 0x01u);
        CHECK_EQ_U(on(option, 0u, "807C010100", d, &dlen), 0x9000u);
        CHECK(dlen > 2u && d[0] == 0x80u);
        CHECK_EQ_U(on(option, 0u, "807C000100", d, &dlen), 0x9000u);
        CHECK_EQ_U(lsi.selected, 1u);
    }
}

/*
 * A186: TS 102 230-2 v17.5 clauses 6.9.1.19.10 and 6.9.1.19.11 (page 155), test procedures 8 and 9, step by
 * step, option T = 1. The terminal sends no LSI options TLV; the UICC confirms the selection via NAD byte
 * it supports ('81 01 01'). The terminal said nothing of the NAD, which TS 102 221 v18.4 clause 11.1.25.2
 * (page 140) reads as "all bits being set to 0", so the NAD is not used in the card session ("If both the
 * terminal and the UICC support LSI indication via NAD byte, this option shall be used"): the LSE of a
 * command is the one P2 names or the one selected, and a block whose NAD names an LSI is not taken (UD-30).
 */
static void manage_lsi_procedures_8_and_9(void)
{
    uint8_t d[URDOS_RESPONSE_MAX];
    uint8_t atr[URDOS_ATR_MAX];
    size_t dlen;
    size_t n;
    unsigned procedure;
    unsigned yy;

    for (procedure = 8u; procedure <= 9u; procedure++) {
        /* Procedure 8: one LSI; procedure 9: 32 proposed, the two LSEs of this base. */
        unsigned highest = (procedure == 8u) ? 0u : 1u;

        /* Steps 1 and 2: reset; the ATR indicates LSIs (RQ06_0309). Steps 3 and 4: PPS with T = 1 and PPS2, answered (RQ06_0403). */
        lsi_session(ON_T1, highest + 1u);
        /* Step 5: MANAGE LSI (configure LSIs), '80 01 00' (procedure 8) or '80 01 1F' (procedure 9). */
        CHECK_EQ_U(on(ON_T1, 0u, procedure == 8u ? "807C040003800100 00" : "807C04000380011F 00", d, &dlen), 0x9000u);
        /* Step 6: '90 00' and "data = '80 01 XX 81 01 01'" (RQ11_01154, 01155, 01158, 01159). */
        CHECK(data_eq(d, dlen, procedure == 8u ? "800100810101" : "800101810101"));
        CHECK(!lsi.nad && lsi.configured && lsi.highest == highest);
        /* Steps 7 and 8, for each LSI 00 to XX: MANAGE LSI (reset LSE) of LSI YY: '90 00' with its ATR TLV (RQ11_01153, 01162). */
        for (yy = 0u; yy <= highest; yy++) {
            char hex[16];

            (void)snprintf(hex, sizeof(hex), "807C01%02X00", yy);
            CHECK_EQ_U(on(ON_T1, 0u, hex, d, &dlen), 0x9000u);
            n = urdos_card_atr(lsi.lse[yy], atr, sizeof(atr));
            CHECK(n > 0u && dlen == 2u + n && d[0] == 0x80u && d[1] == n && memcmp(&d[2], atr, n) == 0);
            CHECK_EQ_U(lsi.selected, yy);
        }
    }
    /*
     * After procedure 9's configuration, a block whose NAD names LSI 01 (DAD and SAD of Table 7.4): not a NAD of this card
     * session, an R-block with "other errors" and N(R) the N(S) expected (TS 102 221 v18.4 clauses 7.2.3.2.1.1 and
     * 7.2.3.4.2); the same command without the NAD is taken.
     */
    {
        static const uint8_t reset_01[] = { 0x80u, 0x7Cu, 0x01u, 0x01u, 0x00u };
        uint8_t nad = urdos_lsi_nad_of(1u);

        nad = (uint8_t)(((nad & 0x07u) << 4) | ((nad >> 4) & 0x07u));
        CHECK(nad != 0x00u);
        n = t1_raw(&t, nad, (uint8_t)(t.terminal_ns << 6), reset_01, sizeof(reset_01), 0u, got);
        CHECK(r_block(n, t.terminal_ns, 0x02u));
        CHECK_EQ_U(on(ON_T1, 0u, "807C010100", d, &dlen), 0x9000u);
        CHECK(dlen > 2u && d[0] == 0x80u);
    }
}

void test_conf_t1(void);
void test_conf_t1_o5(void);
void test_conf_t1_o5(void)
{
    manage_lsi_procedures_8_and_9();
}

void test_conf_t1(void)
{
    information_field_size();
    atr_for_t1();
    node_address();
    length_and_epilogue();
    information_field();
    error_free_operation();
    protocol_initialization();
    invalid_blocks();
    chaining();
    transport_cases();
    search_record_t1();
    manage_lsi_procedures();
    manage_lsi_procedures_8_and_9();
}
