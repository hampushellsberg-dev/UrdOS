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
 * UrdOS tests: the Pico 2's description of itself against what it sends (78 as amended and
 * 191 D2 and D3; coverage rows A125 and A430; register pages UD-01, UD-02, UD-32 and UX-05).
 *
 * ports/pico2/board.h pico2_features is the one description of the board's electrical facts: ports/pico2/main.c
 * gives it to the card the contacts and the USB link reach, and the cross probe (ports/cross/probe.c,
 * URDOS_BOARD) reads it. Here it is held field by field, and then against the octets a card on a platform sends
 * with it, written out by hand from the clauses: the ATR (TS 102 221 v18.4 clause 6.3; the TA after T=15 coded
 * as TS 102 230-1 v17.3 clause 6.3.4.2 has it, b8 b7 the clock stop and b6 to b1 the classes, so '02' for class
 * B alone with clock stop not supported), the UICC characteristics byte of the MF's FCP (Table 11.6: '20'), the
 * current EF UMPC and the ADFs' application power consumption declare (the board's PICO2_SUPPLY_MA, expected
 * until the bench measures it), and the PPS the card takes (clause 6.4: TA1 '11' offers no other pair, so
 * neither '94', '95' nor '96' is taken). The departure from clause 6.6 (class B without clock stop) is held as
 * UD-01 records it, so that a description that changes either half fails here first.
 *
 * Then the board's silence after termination: urdos_board_silent (urdos/lifecycle.h), which ports/pico2/main.c asks at its
 * start and after every answer and the workstation's model of the board (urdos-host --serve-link, ports/host/link.c) asks
 * the same way: false for a living card, true once a fault count at its limit has terminated it, with the store wiped and
 * the wipe's record in the life-cycle unit before it says so.
 */
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "../ports/pico2/board.h"
#include "check.h"
#include "internal.h"
#include "flash_model.h"
#include "support.h"
#include "urdos/applet_rt.h"
#include "urdos/atr.h"
#include "urdos/card.h"
#include "urdos/iso_t0.h"
#include "urdos/lifecycle.h"
#include "urdos/platform.h"

/*
 * The ATR of a card on a platform with board.h's description: TA1 '95' (F=512, D=16), TD1 '80' (T=0), TD2 'B1'
 * (T=1 second, TA3 TB3 TD3 follow; TS 102 221 v18.4 Annex D example 2), TA3 'FE' (IFSC 254), TB3 '45' (BWI 4,
 * CWI 5), TD3 '3F', TA4 '02' (class B alone), TB4 '82', the historical bytes, TCK 'D5' (the XOR of T0 to the
 * last historical byte). That is the offer of the build switch PICO2_T1_OFFER, held here whichever offer the
 * build takes; a build with PICO2_TA1 '96' sends '96' and TCK 'D6'. The release build's ATR (DEFAULT_ATR): TA1
 * '11', TD1 '80', TD2 '3F' (T = 15 alone, no T = 1), TA3 '02', the historical bytes, TCK '5B'.
 */
#define BOARD_ATR ((PICO2_TA1 == 0x96u) ? "3B979680B1FE453F02828031E073F62117D6" : "3B979580B1FE453F02828031E073F62117D5")
#define DEFAULT_ATR "3B9711803F02828031E073F621175B"

static void test_description(void)
{
    urdos_features board = pico2_features(&urdos_build_features);
    urdos_features rest = board;

    CHECK_EQ_U(board.voltage_classes, URDOS_VOLTAGE_CLASS_B);
    CHECK_EQ_U(board.clock_stop, URDOS_CLOCK_STOP_NOT_SUPPORTED);
    CHECK_EQ_U(board.ta1, PICO2_TA1);
    /*
     * The release build offers (372,1) and T = 0 alone; the switch gives (512,16) and T
     * = 1; (512,32) on the board waits for the bench's measurement (coverage row A125).
     */
#if PICO2_T1_OFFER
    CHECK_EQ_U(PICO2_TA1, 0x95u);
    CHECK_EQ_U(PICO2_INTERFACES, URDOS_ATR_T1);
#else
    CHECK_EQ_U(PICO2_TA1, 0x11u);
    CHECK_EQ_U(PICO2_INTERFACES, 0u);
#endif
    CHECK_EQ_U(PICO2_OPTION_TA1, 0x95u);
    CHECK_EQ_U(PICO2_OPTION_INTERFACES, URDOS_ATR_T1);
    /* Class C is not claimed: the board's regulator does not start on it (VSYS under 1.8 V), and its pins do not see 1.8 V. */
    CHECK((board.voltage_classes & URDOS_VOLTAGE_CLASS_C) == 0u);
    /* Class A is not claimed until it is measured on the terminal's supply (the bench's P6). */
    CHECK((board.voltage_classes & URDOS_VOLTAGE_CLASS_A) == 0u);
    /*
     * The board's current, expected 35 mA ('23') until the bench's P2 measures it, within the 50 mA Table 6.3
     * gives class B, above the build's '0A' (the workstation card's, which draws nothing from the terminal).
     */
    CHECK_EQ_U(board.max_power_ma, 0x23u);
    CHECK(board.max_power_ma >= 0x0Au && board.max_power_ma <= 50u && board.max_power_ma != urdos_build_features.max_power_ma);
    /* UD-01: clause 6.6 asks clock stop of a card with any class but A; the board has class B and none. Held as recorded. */
    CHECK((board.voltage_classes & (uint8_t)~URDOS_VOLTAGE_CLASS_A) != 0u && board.clock_stop == URDOS_CLOCK_STOP_NOT_SUPPORTED);
    /*
     * UD-02: (372,1) in the release build, or F=512 with D=16 (or 32 where a build
     * says '96'), never D=64 ('97', Table 6.6's edges are not the paddle's).
     */
    CHECK(board.ta1 == 0x11u || ((board.ta1 & 0xF0u) == 0x90u && (board.ta1 & 0x0Fu) >= 0x05u && (board.ta1 & 0x0Fu) <= 0x06u));
    /* Everything else is the build's: the board changes its electrical facts only. */
    rest.voltage_classes = urdos_build_features.voltage_classes;
    rest.clock_stop = urdos_build_features.clock_stop;
    rest.ta1 = urdos_build_features.ta1;
    rest.max_power_ma = urdos_build_features.max_power_ma;
    /*
     * Field for field, which memcmp is up to the octets after increased_idle_current and from
     * functions on: between the two lies the padding of functions' alignment, which a structure
     * returned by value leaves undefined (the fourth field made the compiler store it).
     */
    {
        size_t gap = offsetof(urdos_features, increased_idle_current) + sizeof(rest.increased_idle_current);
        size_t from = offsetof(urdos_features, functions);

        CHECK(from - gap <= 1u && from + sizeof(rest.functions) == sizeof(rest));
        CHECK(memcmp(&rest, &urdos_build_features, gap) == 0);
        CHECK(memcmp((const uint8_t *)&rest + from, (const uint8_t *)&urdos_build_features + from, sizeof(rest) - from) == 0);
    }
    /* Table 11.6: b6 class B, b5 (class A) clear, b1 b3 b4 clear (clock stop not allowed). */
    CHECK_EQ_U(urdos_features_uicc_characteristics(&board), 0x20u);
    /* The cross probe takes the board's description through this name (ports/cross/probe.c). */
    {
        urdos_features probe = urdos_board_features(&urdos_build_features);
        uint8_t atr_probe[URDOS_ATR_MAX];
        uint8_t atr_board[URDOS_ATR_MAX];
        size_t n_probe = urdos_atr_build(&probe, atr_probe, sizeof(atr_probe));

        /* Field by field and by the ATR: a structure returned by value carries no defined padding to compare. */
        CHECK(probe.voltage_classes == board.voltage_classes && probe.clock_stop == board.clock_stop && probe.ta1 == board.ta1 &&
              probe.max_power_ma == board.max_power_ma);
        CHECK(n_probe != 0u && n_probe == urdos_atr_build(&board, atr_board, sizeof(atr_board)) && memcmp(atr_probe, atr_board, n_probe) == 0);
    }
}

/* The UICC characteristics byte ('80' inside the proprietary template 'A5') of an FCP; -1 when it has none. */
static int characteristics_of(const uint8_t *fcp, size_t len)
{
    size_t at = 2u;

    if (len < 2u || fcp[0] != 0x62u || (size_t)fcp[1] + 2u > len) {
        return -1;
    }
    len = (size_t)fcp[1] + 2u;
    while (at + 2u <= len) {
        uint8_t tag = fcp[at];
        size_t l = fcp[at + 1u];

        if (at + 2u + l > len) {
            return -1;
        }
        if (tag == 0xA5u) {
            size_t in = at + 2u;

            while (in + 2u <= at + 2u + l) {
                if (fcp[in] == 0x80u && fcp[in + 1u] == 1u && in + 3u <= at + 2u + l) {
                    return fcp[in + 2u];
                }
                in += 2u + fcp[in + 1u];
            }
        }
        at += 2u + l;
    }
    return -1;
}

/* The value of the object `tag` inside the proprietary template 'A5' of an FCP, its length in *len; NULL when it has none. */
static const uint8_t *proprietary_of(const uint8_t *fcp, size_t fcp_len, uint8_t tag, size_t *len)
{
    size_t at = 2u;

    if (fcp_len < 2u || fcp[0] != 0x62u || (size_t)fcp[1] + 2u > fcp_len) {
        return NULL;
    }
    fcp_len = (size_t)fcp[1] + 2u;
    while (at + 2u <= fcp_len) {
        size_t l = fcp[at + 1u];

        if (at + 2u + l > fcp_len) {
            return NULL;
        }
        if (fcp[at] == 0xA5u) {
            size_t in = at + 2u;

            while (in + 2u <= at + 2u + l && in + 2u + fcp[in + 1u] <= at + 2u + l) {
                if (fcp[in] == tag) {
                    *len = fcp[in + 1u];
                    return &fcp[in + 2u];
                }
                in += 2u + fcp[in + 1u];
            }
        }
        at += 2u + l;
    }
    return NULL;
}

static size_t pps_answer(urdos_card *c, const uint8_t *request, size_t len, uint8_t *answer, bool *speed)
{
    static urdos_t0 t0;
    uint8_t atr[URDOS_ATR_MAX];
    size_t n = 0u;
    size_t i;

    *speed = false;
    (void)urdos_t0_activate(&t0, c, true, atr, sizeof(atr));
    for (i = 0u; i < len && n == 0u; i++) {
        n = urdos_t0_take(&t0, request[i], answer, URDOS_T0_SEND_MAX, speed);
    }
    return n;
}

static void test_sent(void)
{
    static const uint8_t pps_96[] = { 0xFF, 0x10, 0x96, 0x79 };
    static const uint8_t pps_95[] = { 0xFF, 0x10, 0x95, 0x7A };
    static const uint8_t pps_94[] = { 0xFF, 0x10, 0x94, 0x7B };
    static const uint8_t pps0_alone[] = { 0xFF, 0x00, 0xFF };
    static uint8_t answer[URDOS_T0_SEND_MAX];
    urdos_features board = pico2_features(&urdos_build_features);
    const urdos_features *held;
    uint8_t want[URDOS_ATR_MAX];
    uint8_t atr[URDOS_ATR_MAX];
    size_t want_len = hex_bytes(BOARD_ATR, want, sizeof(want));
    size_t n;
    bool speed = false;
    unsigned sw;

    fresh_on(TEST_ON_SLICE_PAGE, 0u);
    CHECK(card.platform != NULL);
    held = card.features;
    card.features = &board;
    /* The release build's ATR first, then the switch's offer, which the rest of this test holds. */
    if (!PICO2_T1_OFFER && PICO2_TA1 == 0x11u) {
        uint8_t plain[URDOS_ATR_MAX];
        size_t plain_len = hex_bytes(DEFAULT_ATR, plain, sizeof(plain));

        card.interfaces = PICO2_INTERFACES;
        urdos_card_power_on(&card);
        n = urdos_card_atr(&card, atr, sizeof(atr));
        CHECK(n == plain_len && memcmp(atr, plain, n) == 0);
    }
    if (PICO2_TA1 != 0x96u) {
        board.ta1 = PICO2_OPTION_TA1;
    }
    card.interfaces = PICO2_OPTION_INTERFACES;
    urdos_card_power_on(&card);
    n = urdos_card_atr(&card, atr, sizeof(atr));
    CHECK(n == want_len && memcmp(atr, want, n) == 0);
    if (n != want_len || memcmp(atr, want, n) != 0) {
        size_t i;

        printf("  the board's ATR: ");
        for (i = 0u; i < n; i++) {
            printf("%02X", atr[i]);
        }
        printf(", written from the clauses: %s\n", BOARD_ATR);
    }
    /* The MF's FCP says the same as the ATR: class B, clock stop not allowed (TS 102 221 v18.4 clause 11.1.1.4.6.1). */
    sw = run_hex("00 A4 00 04 02 3F 00");
    if ((sw & 0xFF00u) == 0x6100u) {
        char get[16];

        (void)snprintf(get, sizeof(get), "00 C0 00 00 %02X", sw & 0xFFu);
        sw = run_hex(get);
    }
    CHECK_EQ_U(sw, 0x9000u);
    CHECK_EQ_U((unsigned)characteristics_of(out, out_len), 0x20u);
    /*
     * PPS: with TA1 '95' each of '95' and '94' is taken, echoed, and the speed changes after it; '96' only where the
     * build's TA1 is '96', and then by the same rule (the '96' board is held below with a description of its own).
     */
    n = pps_answer(&card, pps_96, sizeof(pps_96), answer, &speed);
    if (PICO2_TA1 == 0x96u) {
        CHECK(n == sizeof(pps_96) && memcmp(answer, pps_96, n) == 0 && speed);
    } else {
        CHECK(n == sizeof(pps0_alone) && memcmp(answer, pps0_alone, n) == 0 && !speed);
    }
    n = pps_answer(&card, pps_95, sizeof(pps_95), answer, &speed);
    CHECK(n == sizeof(pps_95) && memcmp(answer, pps_95, n) == 0 && speed);
    n = pps_answer(&card, pps_94, sizeof(pps_94), answer, &speed);
    CHECK(n == sizeof(pps_94) && memcmp(answer, pps_94, n) == 0 && speed);
    /* '97' (512,64) is not, nor any F but 512: answered with PPS0 alone, at (372,1). */
    {
        static const uint8_t pps_97[] = { 0xFF, 0x10, 0x97, 0x78 };
        static const uint8_t pps_13[] = { 0xFF, 0x10, 0x13, 0xFC };

        n = pps_answer(&card, pps_97, sizeof(pps_97), answer, &speed);
        CHECK(n == sizeof(pps0_alone) && memcmp(answer, pps0_alone, n) == 0 && !speed);
        n = pps_answer(&card, pps_13, sizeof(pps_13), answer, &speed);
        CHECK(n == sizeof(pps0_alone) && memcmp(answer, pps0_alone, n) == 0 && !speed);
    }
    /* A board built with TA1 '96': '96', '95' and '94' each taken, at D = 32, 16 and 8; '97' still not. */
    {
        static const uint8_t pps_97[] = { 0xFF, 0x10, 0x97, 0x78 };
        urdos_features fast = board;
        static urdos_t0 t0;

        fast.ta1 = 0x96u;
        card.features = &fast;
        n = pps_answer(&card, pps_96, sizeof(pps_96), answer, &speed);
        CHECK(n == sizeof(pps_96) && memcmp(answer, pps_96, n) == 0 && speed);
        n = pps_answer(&card, pps_95, sizeof(pps_95), answer, &speed);
        CHECK(n == sizeof(pps_95) && memcmp(answer, pps_95, n) == 0 && speed);
        n = pps_answer(&card, pps_94, sizeof(pps_94), answer, &speed);
        CHECK(n == sizeof(pps_94) && memcmp(answer, pps_94, n) == 0 && speed);
        n = pps_answer(&card, pps_97, sizeof(pps_97), answer, &speed);
        CHECK(n == sizeof(pps0_alone) && memcmp(answer, pps0_alone, n) == 0 && !speed);
        /* PPS1 '93' (F=512, D=4) is no pair of clause 6.3.2, whatever TA1 offers; nor '15' or 'A5' (F=372, F=768, D=16). */
        {
            static const uint8_t pps_93[] = { 0xFF, 0x10, 0x93, 0x7C };
            static const uint8_t pps_15[] = { 0xFF, 0x10, 0x15, 0xFA };
            static const uint8_t pps_a5[] = { 0xFF, 0x10, 0xA5, 0x4A };

            n = pps_answer(&card, pps_93, sizeof(pps_93), answer, &speed);
            CHECK(n == sizeof(pps0_alone) && memcmp(answer, pps0_alone, n) == 0 && !speed);
            n = pps_answer(&card, pps_15, sizeof(pps_15), answer, &speed);
            CHECK(n == sizeof(pps0_alone) && memcmp(answer, pps0_alone, n) == 0 && !speed);
            n = pps_answer(&card, pps_a5, sizeof(pps_a5), answer, &speed);
            CHECK(n == sizeof(pps0_alone) && memcmp(answer, pps0_alone, n) == 0 && !speed);
        }
        /* A TA1 of '97' would not make D = 64 taken (UD-02), and one of F=372 ('16') takes no F=512 pair. */
        fast.ta1 = 0x97u;
        n = pps_answer(&card, pps_97, sizeof(pps_97), answer, &speed);
        CHECK(n == sizeof(pps0_alone) && memcmp(answer, pps0_alone, n) == 0 && !speed);
        n = pps_answer(&card, pps_96, sizeof(pps_96), answer, &speed);
        CHECK(n == sizeof(pps_96) && memcmp(answer, pps_96, n) == 0 && speed);
        fast.ta1 = 0x16u;
        n = pps_answer(&card, pps_96, sizeof(pps_96), answer, &speed);
        CHECK(n == sizeof(pps0_alone) && memcmp(answer, pps0_alone, n) == 0 && !speed);
        fast.ta1 = 0x96u;
        /* The etu after each: 512 / D clock cycles. */
        {
            static const uint8_t *const reqs[3] = { pps_94, pps_95, pps_96 };
            static const uint32_t etu[3] = { 64u, 32u, 16u };
            uint8_t a[URDOS_ATR_MAX];
            size_t k;
            size_t i;

            for (k = 0u; k < 3u; k++) {
                (void)urdos_t0_activate(&t0, &card, true, a, sizeof(a));
                n = 0u;
                for (i = 0u; i < 4u && n == 0u; i++) {
                    n = urdos_t0_take(&t0, reqs[k][i], answer, URDOS_T0_SEND_MAX, &speed);
                }
                CHECK(n == 4u && speed && urdos_t0_etu_clocks(&t0) == etu[k] && t0.protocol == 0u);
            }
        }
        card.features = &board;
    }
    /*
     * An ADF's application power consumption (clause 11.1.1.4.6.2): the lowest class the card supports, coded
     * as Table 6.1's indication (class B, '02'), the board's current ('23'), no reference frequency ('FF').
     */
    {
        static uint8_t fcp[URDOS_RESPONSE_MAX];
        static const uint8_t power[] = { 0x02u, 0x23u, 0xFFu };
        const uint8_t *value;
        size_t value_len = 0u;

        fresh();
        card.features = &board;
        n = urdos_fcp_build(&card, tree.usim, fcp);
        value = proprietary_of(fcp, n, 0x81u, &value_len);
        CHECK(value != NULL && value_len == sizeof(power) && memcmp(value, power, sizeof(power)) == 0);
        card.features = held;
        fresh_on(TEST_ON_SLICE_PAGE, 0u);
        held = card.features;
    }
    /* The workstation's card offers '95': '95' taken there, '96' not (UD-02: (512,32) on the board's contacts alone). */
    card.features = held;
    n = pps_answer(&card, pps_95, sizeof(pps_95), answer, &speed);
    CHECK(n == sizeof(pps_95) && memcmp(answer, pps_95, n) == 0 && speed);
    n = pps_answer(&card, pps_96, sizeof(pps_96), answer, &speed);
    CHECK(n == sizeof(pps0_alone) && memcmp(answer, pps0_alone, n) == 0 && !speed);
}

/* ---- the silence after termination ---- */

#if URDOS_APPLET_RUNTIME
#define SILENT_LC_UNIT 4096u
static flash_model silent_lc;

static bool store_erased(void)
{
    uint32_t i;

    for (i = 0u; i < card_flash.api.size; i++) {
        if (card_flash.bytes[i] != 0xFFu) {
            return false;
        }
    }
    return true;
}

static void test_silent(void)
{
    uint8_t limit[2] = { 0x00u, 0x01u };

    CHECK(!urdos_board_silent(NULL));
    flash_model_init(&silent_lc, SILENT_LC_UNIT, 256u, SILENT_LC_UNIT);
    (void)silent_lc.api.erase(silent_lc.api.ctx, 0u);
    fresh_on(TEST_ON_SLICE_SECTOR, 0u);
    CHECK(card.platform != NULL);
    if (card.platform == NULL) {
        return;
    }
    /* A place of the applet runtime with a fault latch and no runtime (urdos/applet_rt.h). */
    urdos_card_set_applet_rt(&card, urdos_applet_rt_for_test(0u, false, 0u, NULL, NULL, false));
    CHECK(!urdos_card_set_lifecycle(&card, &silent_lc.api, &card_flash.api));
    /* A living card: the board answers, and asking changes nothing. */
    CHECK(!urdos_board_silent(&card));
    CHECK(!urdos_board_silent(&card));
    CHECK(card.powered);
    CHECK(!store_erased());
    /* A fault limit of 1 and one detection, as a countermeasure makes it (tests/test_terminate.c): TERMINATED. */
    CHECK(urdos_tx_begin(&card.platform->tx));
    CHECK_EQ_U(urdos_platform_put(card.platform, URDOS_PLATFORM_FAULT_LIMIT, limit, sizeof(limit)), URDOS_PLATFORM_OK);
    CHECK(urdos_tx_commit(&card.platform->tx));
    CHECK(urdos_applet_rt_fault(&card, 0x23u));
    CHECK(urdos_card_terminated(&card));
    CHECK(urdos_lc_terminated(&silent_lc.api));
    /* Silent: the wipe has run to its record and the store is erased whole before it says so; the card is off. */
    CHECK(urdos_board_silent(&card));
    CHECK(urdos_lc_wiped(&silent_lc.api));
    CHECK(store_erased());
    CHECK(!card.powered);
    /* And stays so: the next start of a board finds the unit TERMINATED and the card silent again. */
    urdos_card_init(&card, &urdos_build_features, NULL);
    (void)urdos_card_set_lifecycle(&card, &silent_lc.api, &card_flash.api);
    CHECK(urdos_board_silent(&card));
    fresh();
}
#endif

/*
 * What a terminal reads in EF UMPC (TS 102 221 v18.4 clause 13.6, Table 13.8) of a card with the board's
 * description, on the profile's file system and on the default one: byte 1 the board's current, T_OP kept,
 * after the card's first start; written once (core/src/card.c start_platform), and no write at the start after.
 */
static unsigned umpc_first(void)
{
    unsigned sw = run_hex("00 B0 88 00 05");

    return (sw == 0x9000u && out_len == URDOS_UMPC_SIZE + 2u) ? out[0] : 0x100u;
}

static void test_umpc(void)
{
    urdos_features board = pico2_features(&urdos_build_features);
    unsigned long programs;
    unsigned enabled;
    unsigned spare;
    unsigned b;

    for (b = 0u; b < 2u; b++) {
        fresh_on(b == 0u ? TEST_ON_SLICE_PAGE : TEST_ON_SLICE_SECTOR, 0u);
        /* The image's EF UMPC as the tests' image makes it: 60 mA ('3C'), T_OP 60 s ('3C'); the workstation never writes it. */
        CHECK_EQ_U(umpc_first(), 0x3Cu);
        urdos_card_power_off(&card);
        urdos_card_power_on(&card);
        CHECK_EQ_U(umpc_first(), 0x3Cu);
        card.features = &board;
        urdos_card_power_off(&card);
        urdos_card_power_on(&card);
        enabled = umpc_first();
        CHECK_EQ_U(enabled, 0x23u);
        CHECK(out_len == URDOS_UMPC_SIZE + 2u && out[1] == 0x3Cu);
        programs = card_flash.programs;
        urdos_card_power_off(&card);
        urdos_card_power_on(&card);
        CHECK_EQ_U(umpc_first(), 0x23u);
        CHECK_EQ_U(card_flash.programs - programs, 0u);
        /* The default file system (no profile enabled): made with the build's figure, settled at the start as well. */
        CHECK(test_disable_profile());
        /* power_cycle made the card again with the build's description: the board's again, and a start. */
        CHECK_EQ_U(umpc_first(), 0x0Au);
        card.features = &board;
        urdos_card_power_off(&card);
        urdos_card_power_on(&card);
        spare = umpc_first();
        CHECK_EQ_U(spare, 0x23u);
        card.features = &urdos_build_features;
    }
    fresh();
}

void test_pico2_board(void); /* tests/test_main.c */
void test_pico2_board(void)
{
    test_description();
    test_sent();
    test_umpc();
#if URDOS_APPLET_RUNTIME
    test_silent();
#else
    urdos_test_skip("pico2 board: the silence after a termination by the runtime's fault latch");
#endif
    fresh();
}
