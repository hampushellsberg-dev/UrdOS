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
 * UrdOS tests: what the conformance test specification asks below the file system, as far as a
 * card without a board can be asked. TS 102 230-2 v17.5 clauses 6.4.2.1 and 6.4.2.3 (the ATR's
 * content, with a reader of the ATR that follows the interface bytes as ISO/IEC 7816-3 chains
 * them), 6.4.4 (what a reset does), 6.4.5 step 2 (the clock stop indicator) and 6.5.3.1 (the four
 * cases of an APDU under T = 0, at the level of the APDU: the procedure bytes of the character
 * layer are the board's).
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "../core/src/admin.h"
#include "urdos/access.h"
#include "urdos/atr.h"
#include "urdos/fs.h"
#include "urdos/iso_t0.h"

typedef struct {
    bool whole;              /* every byte the format announces is there, and TCK closes it */
    bool t15;                /* a TD announces T = 15 */
    bool has_ta2;            /* the specific mode byte */
    bool has_ta_after_t15;
    bool has_tb_after_t15;
    uint8_t ta_after_t15;
    uint8_t tb_after_t15;
    uint8_t historical[15];
    uint8_t historical_len;
} atr_reading;

/* TS, T0, then TAi TBi TCi TDi as the high nibble of the TD before says; the historical bytes; TCK. */
static atr_reading read_atr(const uint8_t *atr, size_t len)
{
    atr_reading r;
    size_t at = 2u;
    uint8_t y;
    uint8_t protocol = 0u;
    bool other_than_t0 = false;
    uint8_t x = 0u;
    size_t i;
    unsigned round;

    memset(&r, 0, sizeof(r));
    if (len < 2u || (atr[0] != 0x3Bu && atr[0] != 0x3Fu)) {
        return r;
    }
    y = atr[1] >> 4;
    r.historical_len = atr[1] & 0x0Fu;
    for (round = 1u;; round++) {
        bool after_t15 = r.t15 && protocol == 15u;

        if ((y & 0x01u) != 0u) {
            if (at >= len) {
                return r;
            }
            r.has_ta2 = r.has_ta2 || round == 2u;
            if (after_t15 && !r.has_ta_after_t15) {
                r.has_ta_after_t15 = true;
                r.ta_after_t15 = atr[at];
            }
            at++;
        }
        if ((y & 0x02u) != 0u) {
            if (at >= len) {
                return r;
            }
            if (after_t15 && !r.has_tb_after_t15) {
                r.has_tb_after_t15 = true;
                r.tb_after_t15 = atr[at];
            }
            at++;
        }
        if ((y & 0x04u) != 0u) {
            at++;
        }
        if ((y & 0x08u) == 0u) {
            break;
        }
        if (at >= len) {
            return r;
        }
        y = atr[at] >> 4;
        protocol = atr[at] & 0x0Fu;
        other_than_t0 = other_than_t0 || protocol != 0u;
        r.t15 = r.t15 || protocol == 15u;
        at++;
    }
    if (at + r.historical_len > len) {
        return r;
    }
    memcpy(r.historical, &atr[at], r.historical_len);
    at += r.historical_len;
    /* TCK is there when a protocol other than T = 0 is named, and makes the XOR of T0 to TCK zero. */
    if (other_than_t0) {
        if (at + 1u != len) {
            return r;
        }
        for (i = 1u; i < len; i++) {
            x ^= atr[i];
        }
        r.whole = x == 0u;
    } else {
        r.whole = at == len;
    }
    return r;
}

/* ---- clause 6.4.2.1.3: major capabilities ---- */
static void test_major_capabilities(void)
{
    uint8_t atr[URDOS_ATR_MAX];
    atr_reading r;
    size_t n;

    /* Step 1: reset; the ATR is the same after a cold and after a warm reset, and for each voltage class. */
    fresh();
    n = urdos_card_atr(&card, atr, sizeof(atr));
    r = read_atr(atr, n);
    /* Step 2: an ATR of the format, with the T = 15 parameter. */
    CHECK(r.whole);
    CHECK(r.t15);
    CHECK(r.has_ta_after_t15);
    /* The historical bytes, in this order: the category indicator '80', card data service, card capabilities. */
    CHECK(r.historical_len >= 6u);
    CHECK_EQ_U(r.historical[0], 0x80);
    CHECK_EQ_U(r.historical[1], 0x31);   /* tag '3', one byte: card data service */
    CHECK_EQ_U(r.historical[3] & 0xF0u, 0x70); /* tag '7': card capabilities */
    CHECK_EQ_U(r.historical_len, 3u + 1u + (r.historical[3] & 0x0Fu));
    urdos_card_reset(&card);
    {
        uint8_t again[URDOS_ATR_MAX];

        CHECK_EQ_U(urdos_card_atr(&card, again, sizeof(again)), n);
        CHECK(memcmp(atr, again, n) == 0);
    }
    /* The reader itself: an ATR cut short, or with a wrong TCK, does not read as whole. */
    CHECK(!read_atr(atr, n - 1u).whole);
    atr[n - 1u] ^= 0x01u;
    CHECK(!read_atr(atr, n).whole);
}

/* ---- clause 6.4.2.3.3: the global interface bytes ---- */
static void test_global_interface_bytes(void)
{
    urdos_features with = urdos_build_features;
    uint8_t atr[URDOS_ATR_MAX];
    atr_reading r;
    size_t n;

    /*
     * Steps 1 and 2. This build has the eUICC functions (O_EUICC, since SGP.22 v2.7 clause 3.4.1): the first TB
     * after T = 15 is there, with the value of TS 102 221 Table 6.7, '82'.
     */
    CHECK(urdos_build_features.euicc_functions);
    n = urdos_atr_build(&urdos_build_features, atr, sizeof(atr));
    r = read_atr(atr, n);
    CHECK(r.whole);
    CHECK(r.has_tb_after_t15);
    CHECK_EQ_U(r.tb_after_t15, 0x82);
    /* A build without them, and none of the other options step 2 names: the byte is absent, or '00'. */
    with.euicc_functions = false;
    n = urdos_atr_build(&with, atr, sizeof(atr));
    r = read_atr(atr, n);
    CHECK(r.whole);
    CHECK(!r.has_tb_after_t15 || r.tb_after_t15 == 0x00u);
}

#define USIM "A0000000871002FF49FF0589"
#define PIN1 "30303030FFFFFFFF"

/*
 * "PIN" of the procedures is the level 1 key reference (TS 102 230-2 v17.5 clause 4.5.3), PIN 1
 * here. The image keeps it disabled, so that a terminal needs no PIN at power-up; the procedures
 * expect a card that asks for it. Enabling it and resetting is the start state, not a step.
 */
static void start_with_pin(void)
{
    fresh();
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
    urdos_card_reset(&card);
}

/* ---- clause 6.4.4: reset procedures 1 to 3 (procedure 4 is for a card in specific mode) ---- */
static void test_reset_procedures(void)
{
    uint8_t first[URDOS_ATR_MAX];
    uint8_t atr[URDOS_ATR_MAX];
    atr_reading r;
    size_t n;

    /* Procedure 1 (clause 6.4.4.3). Steps 1 to 4: a PIN verified before a reset; the ATR has no TA2. */
    start_with_pin();
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    n = urdos_card_atr(&card, atr, sizeof(atr));
    r = read_atr(atr, n);
    CHECK(r.whole);
    CHECK(!r.has_ta2);
    /* Steps 5 to 7: EF.PL is updated with the PIN, and the reset took the verification away. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2F05"), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 00 00 02 0000"), 0x6982);
    /* Steps 8 to 13: the same over a warm reset. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 00 00 02 656E"), 0x9000); /* not a step: with the PIN the update is taken */
    urdos_card_reset(&card);
    n = urdos_card_atr(&card, atr, sizeof(atr));
    CHECK(read_atr(atr, n).whole);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2F05"), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 00 00 02 0000"), 0x6982);

    /* Procedure 2 (clause 6.4.4.4): the ATR after a warm reset is the same with an application selected before it. */
    fresh();
    urdos_card_reset(&card);
    n = urdos_card_atr(&card, first, sizeof(first));
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    urdos_card_reset(&card);
    CHECK_EQ_U(urdos_card_atr(&card, atr, sizeof(atr)), n);
    CHECK(memcmp(first, atr, n) == 0);
    /* And the reset ended the application session. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x6A82);

    /* Procedure 3 (clause 6.4.4.5): no TA2 after a warm reset, twice. */
    fresh();
    urdos_card_reset(&card);
    CHECK(!read_atr(atr, urdos_card_atr(&card, atr, sizeof(atr))).has_ta2);
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    urdos_card_reset(&card);
    CHECK(!read_atr(atr, urdos_card_atr(&card, atr, sizeof(atr))).has_ta2);

    /* Clause 6.4.5.3 step 2: the first TA after T = 15 says in b8 b7 that the clock may be stopped. */
    r = read_atr(atr, urdos_card_atr(&card, atr, sizeof(atr)));
    CHECK(r.has_ta_after_t15);
    CHECK((r.ta_after_t15 & 0xC0u) != 0u);
}

/* ---- clause 6.5.3.1.2.3: a case 1 command ---- */
static void test_case_1(void)
{
    start_with_pin();
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    /* Steps 3 and 4: VERIFY PIN with no data says how many attempts are left. */
    CHECK_EQ_U(run_hex("00 20 00 01"), 0x63C3);
    CHECK_EQ_U(run_hex("00 20 00 01 00"), 0x63C3); /* as T = 0 carries it, with P3 = '00' */
    /* Steps 5 and 6: a P2 that is no key reference: incorrect parameters P1 to P2. */
    CHECK_EQ_U(run_hex("00 20 00 00"), 0x6A86);
}

/* ---- clause 6.5.3.1.3.3: a case 2 command. EF_TRANSPARENT is EF_TRANS_1 ('6F0A', 11 bytes). ---- */
static void test_case_2(void)
{
    start_with_pin();
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0A"), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    /* Steps 5 and 6. */
    CHECK_EQ_U(run_hex("00 B0 00 00 0B"), 0x9000);
    CHECK(data_is("A1A2A3A4A5A6A7A8A90000"));
    /* Steps 7 and 8: an offset the file does not have: '6B 00', one of the two words the step allows. */
    CHECK_EQ_U(run_hex("00 B0 00 FF 0B"), 0x6B00);
}

/* ---- clause 6.5.3.1.4.3: a case 3 command ---- */
static void test_case_3(void)
{
    start_with_pin();
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0A"), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    /* Steps 5 to 8. */
    CHECK_EQ_U(run_hex("00 D6 00 00 0B 1122334455667788990011"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 0B"), 0x9000);
    CHECK(data_is("1122334455667788990011"));
    /* Steps 9 and 10: an offset the file does not have. */
    CHECK_EQ_U(run_hex("00 D6 00 FF 0B 1122334455667788990011"), 0x6B00);
    /* Step 11: the content as it was. */
    CHECK_EQ_U(run_hex("00 D6 00 00 0B A1A2A3A4A5A6A7A8A90000"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 0B"), 0x9000);
    CHECK(data_is("A1A2A3A4A5A6A7A8A90000"));
}

/* ---- clause 6.5.3.1.5.3: a case 4 command. EF_TRANSPARENT is EF.IMSI, as its USIM example. ---- */
static void test_case_4(void)
{
    uint8_t fcp[URDOS_RESPONSE_MAX];
    unsigned sw;
    unsigned xx;
    unsigned yy;

    fresh();
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    /* Steps 3 to 8: '61 xx', then the FCP with GET RESPONSE of that length. */
    sw = run_hex("00 A4 00 04 02 6F07");
    CHECK_EQ_U(sw & 0xFF00u, 0x6100);
    xx = sw & 0xFFu;
    CHECK(xx > 4u);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)xx), 0x9000);
    CHECK_EQ_U(out_len, xx + 2u);
    CHECK_EQ_U(out[0], 0x62);
    CHECK_EQ_U(out[1], xx - 2u);
    memcpy(fcp, out, xx);
    /* Steps 9 and 10: a P1 that Table 11.1 does not define: '6A 86', one of the two words the step allows. */
    CHECK_EQ_U(run_hex("00 A4 0A 04 02 6F07"), 0x6A86);
    /* Steps 11 to 16: the FCP in two parts. */
    sw = run_hex("00 A4 00 04 02 6F07");
    CHECK_EQ_U(sw, 0x6100u | xx);
    yy = xx / 2u;
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)yy), 0x6100u | (xx - yy));
    CHECK(out_len == yy + 2u && memcmp(out, fcp, yy) == 0);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(xx - yy)), 0x9000);
    CHECK(out_len == xx - yy + 2u && memcmp(out, &fcp[yy], xx - yy) == 0);
}

/* ---- clause 6.5.3.1.6.1.3: '6C xx' with a case 2 command ---- */
static void test_case_2_wrong_le(void)
{
    start_with_pin();
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0A"), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    /* Steps 5 to 8. */
    CHECK_EQ_U(run_hex("00 B0 00 00 00"), 0x6C0B);
    CHECK_EQ_U(run_hex("00 B0 00 00 0B"), 0x9000);
    CHECK(data_is("A1A2A3A4A5A6A7A8A90000"));
    /* Steps 9 to 12: with an offset the file does not have, whatever P3 says. */
    CHECK_EQ_U(run_hex("00 B0 00 FF 00"), 0x6B00);
    CHECK_EQ_U(run_hex("00 B0 00 FF 15"), 0x6B00);
}

/*
 * Row A143: the termination state in the ATR, TS 102 222 v17.1 clause 6.9.1 (page 21): "The termination state
 * should be indicated in the ATR (see ISO/IEC 7816-4 [2]) using the coding shown in ISO/IEC 7816-4". The historical bytes
 * are COMPACT-TLV (TS 102 221 v18.4 clause 6.3.1); the status indicator is tag '8', its byte the life cycle status, and
 * the termination state is '0000 11xx' (TS 102 221 v18.4 Table 11.7b, page 99).
 */

/* The MF's rule given TERMINATE CARD USAGE: its EF.ARR record with an AM_DO '84' naming 'FE' (TS 102 221 v18.4 clause 9.2.2). */
static bool grant_terminate_card_usage(void)
{
    urdos_file_info mf;
    urdos_file_info arr;
    uint8_t record[URDOS_RECORD_LENGTH_MAX];
    urdos_node node;
    size_t at;
    bool ok;
    static const uint8_t grant[] = { 0x84u, 0x01u, 0xFEu, 0x90u, 0x00u };

    if (!urdos_fs_info(card.fs, urdos_fs_mf(card.fs), &mf) || (node = urdos_access_arr(card.fs, urdos_fs_mf(card.fs))) == URDOS_NODE_NONE ||
        !urdos_fs_info(card.fs, node, &arr) || !urdos_fs_read_record(card.fs, node, mf.arr_record, record)) {
        return false;
    }
    for (at = 0u; at < arr.record_length && record[at] != 0xFFu; at++) {
    }
    if (at + sizeof(grant) > arr.record_length) {
        return false;
    }
    memcpy(&record[at], grant, sizeof(grant));
    test_work_begins();
    ok = urdos_fs_write_record(card.fs, node, mf.arr_record, record);
    test_work_ends();
    return ok;
}

/* The status indicator among the COMPACT-TLV objects after the category indicator '80': its byte, or -1 when absent. */
static int status_indicator(const atr_reading *r)
{
    size_t at = 1u;

    while (at < r->historical_len) {
        uint8_t tag = (uint8_t)(r->historical[at] >> 4);
        size_t len = r->historical[at] & 0x0Fu;

        if (at + 1u + len > r->historical_len) {
            return -2;
        }
        if (tag == 0x8u) {
            return len == 1u ? (int)r->historical[at + 1u] : -2;
        }
        at += 1u + len;
    }
    return -1;
}

static urdos_t0 atr_t0;

static void test_atr_termination(void)
{
    uint8_t before[URDOS_ATR_MAX];
    uint8_t after[URDOS_ATR_MAX];
    uint8_t want[URDOS_ATR_MAX];
    size_t n_before;
    size_t n_after;
    size_t i;
    uint8_t x = 0u;
    atr_reading r;
    int lcs;

    fresh_on(TEST_ON_STORE_PAGE, 0u);
    n_before = urdos_card_atr(&card, before, sizeof(before));
    r = read_atr(before, n_before);
    CHECK(r.whole);
    CHECK_EQ_U(before[1], 0x97u);
    /* An operational card: no status indicator, so nothing reads as a termination state. */
    CHECK(status_indicator(&r) == -1);
    CHECK(grant_terminate_card_usage());
    CHECK_EQ_U(run_hex("00 FE 00 00"), 0x9000u);
    CHECK(urdos_card_usage_terminated(&card));
    n_after = urdos_card_atr(&card, after, sizeof(after));
    r = read_atr(after, n_after);
    CHECK(r.whole);
    /* The literal octets: T0 '99' (nine historical bytes), the seven of before, '81 0C', a TCK over them. */
    CHECK_EQ_U(n_after, n_before + 2u);
    if (n_before >= 3u && n_before + 2u <= sizeof(want)) {
        memcpy(want, before, n_before - 1u);
        want[1] = 0x99u;
        want[n_before - 1u] = 0x81u;
        want[n_before] = 0x0Cu;
        for (i = 1u; i < n_before + 1u; i++) {
            x ^= want[i];
        }
        want[n_before + 1u] = x;
        CHECK(n_after == n_before + 2u && memcmp(after, want, n_after) == 0);
    }
    lcs = status_indicator(&r);
    CHECK_EQ_U((unsigned)lcs, 0x0Cu);
    CHECK_EQ_U((unsigned)lcs & 0xFCu, 0x0Cu);
    /* Irreversible: after a reset and after a power cycle the same ATR. */
    urdos_card_reset(&card);
    CHECK_EQ_U(urdos_card_atr(&card, before, sizeof(before)), n_after);
    CHECK(memcmp(before, after, n_after) == 0);
    CHECK(power_cycle());
    CHECK(urdos_card_usage_terminated(&card));
    CHECK_EQ_U(urdos_card_atr(&card, before, sizeof(before)), n_after);
    CHECK(memcmp(before, after, n_after) == 0);
    /*
     * The contact layer sends the ATR before the card's start (ports/pico2/contact.c: urdos_t0_atr_first, then
     * urdos_t0_start): the cold ATR of a card powered off, and the warm one after that start, are the same octets.
     */
    urdos_card_power_off(&card);
    CHECK_EQ_U(urdos_t0_atr_first(&atr_t0, &card, true, before, sizeof(before)), n_after);
    CHECK(memcmp(before, after, n_after) == 0);
    urdos_t0_start(&atr_t0);
    CHECK(urdos_card_usage_terminated(&card));
    CHECK_EQ_U(urdos_t0_atr_first(&atr_t0, &card, false, before, sizeof(before)), n_after);
    CHECK(memcmp(before, after, n_after) == 0);
    urdos_t0_start(&atr_t0);
    /* The state is the card's: an interface offer that carries the bit is not taken as it, and too small a buffer gets nothing. */
    fresh_on(TEST_ON_STORE_PAGE, 0u);
    card.interfaces = (uint8_t)(card.interfaces | URDOS_ATR_TERMINATED);
    CHECK_EQ_U(urdos_card_atr(&card, after, sizeof(after)), n_before);
    card.interfaces = (uint8_t)(card.interfaces & (uint8_t)~URDOS_ATR_TERMINATED);
    CHECK_EQ_U(urdos_atr_build_offer(&urdos_build_features, URDOS_ATR_TERMINATED | URDOS_ATR_T1 | URDOS_ATR_LSI, after, URDOS_ATR_MAX),
               URDOS_ATR_MAX);
    CHECK_EQ_U(urdos_atr_build_offer(&urdos_build_features, URDOS_ATR_TERMINATED, after, n_before + 1u), 0u);
}

/*
 * A299, register page UX-90: the card declares no extended length, so the applets get none either (UX-90).
 * The card capabilities' third octet (T7) is coded as in the three examples of TS 102 221 v18.4 Annex D,
 * '15', '17' and '00', each "No extended Lc and Le": '00' or '1n' with n at most 7, never a bit of b8 to
 * b6, which none of the examples sets (the bits' coding is ISO/IEC 7816-4's, not in the library). Every
 * channel count a description can hold, every interface the contacts offer, and the card's own.
 */
static void test_no_extended_length(void)
{
    uint8_t atr[URDOS_ATR_MAX];
    atr_reading r;
    urdos_features f = urdos_build_features;
    unsigned channels;
    unsigned offer;
    size_t n;

    for (offer = 0u; offer <= (URDOS_ATR_T1 | URDOS_ATR_LSI | URDOS_ATR_TERMINATED); offer++) {
        for (channels = 0u; channels <= 255u; channels++) {
            f.logical_channels = (uint8_t)channels;
            n = urdos_atr_build_offer(&f, (uint8_t)offer, atr, sizeof(atr));
            r = read_atr(atr, n);
            CHECK(r.whole);
            CHECK(r.historical_len >= 7u);
            CHECK_EQ_U(r.historical[3], 0x73u);
            CHECK_EQ_U(r.historical[6] & 0xE0u, 0x00u);
            CHECK(r.historical[6] == 0x00u || (r.historical[6] & 0xF8u) == 0x10u);
            CHECK(channels > 1u || r.historical[6] == 0x00u);
        }
    }
    fresh();
    n = urdos_card_atr(&card, atr, sizeof(atr));
    r = read_atr(atr, n);
    CHECK(r.whole);
    CHECK_EQ_U(r.historical[3], 0x73u);
    CHECK_EQ_U(r.historical[6] & 0xE0u, 0x00u);
}

void test_conf_atr_o5(void);
void test_conf_atr_o5(void)
{
    test_atr_termination();
}

void test_conf_atr(void)
{
    test_atr_termination();
    test_major_capabilities();
    test_global_interface_bytes();
    test_reset_procedures();
    test_case_1();
    test_case_2();
    test_case_3();
    test_case_4();
    test_case_2_wrong_le();
    test_no_extended_length();
}
