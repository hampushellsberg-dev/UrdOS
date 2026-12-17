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
 * UrdOS tests: the LSE base and MANAGE LSI (urdos/lsi.h), against TS 102 221 v18.4 clauses 7.5, 8.10 and 11.1.25,
 * Tables 7.4a, 11.34c and 11.34d, every answer held to Table 10.16's column of MANAGE LSI.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "t1_terminal.h"
#include "urdos/atr.h"
#include "urdos/lsi.h"

static urdos_lsi lsi;
static uint8_t reply[URDOS_RESPONSE_MAX + 2u];
static size_t reply_len;

/* One APDU through the base; a MANAGE LSI's status held to Table 10.16 (the procedure bytes '61' and '6C' apart). */
static unsigned base(uint8_t number, const char *hex)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t len = hex_bytes(hex, apdu, sizeof(apdu));
    unsigned sw;

    reply_len = urdos_lsi_apdu(&lsi, number, apdu, len, reply, sizeof(reply));
    if (reply_len < 2u) {
        return 0u;
    }
    sw = (unsigned)((reply[reply_len - 2u] << 8) | reply[reply_len - 1u]);
    if (len >= 2u && apdu[0] == 0x80u && apdu[1] == 0x7Cu && (sw >> 8) != 0x61u && (sw >> 8) != 0x6Cu) {
        CHECK(table_10_16_allows("MANAGE_LSI", sw));
    }
    return sw;
}

static bool reply_is(const char *hex)
{
    uint8_t want[URDOS_RESPONSE_MAX + 2u];
    size_t n = hex_bytes(hex, want, sizeof(want));

    return n == reply_len && memcmp(want, reply, n) == 0;
}

/* Table 7.4a, page 45: the printed rows, the rule between them, and the RFU pairs. */
static void test_nad_encoding(void)
{
    /* Terminal to UICC: DAD (the UICC's address) in b7 to b5, SAD (the terminal's) in b3 to b1. */
    static const struct {
        uint8_t nad;
        uint8_t lsi_number;
    } printed[] = { { 0x00u, 0x00u }, { 0x10u, 0x01u }, { 0x70u, 0x07u }, { 0x01u, 0x08u }, { 0x21u, 0x09u }, { 0x24u, 0x1Fu } };
    unsigned i;
    unsigned seen = 0u;
    uint32_t numbers = 0u;

    for (i = 0u; i < sizeof(printed) / sizeof(printed[0]); i++) {
        CHECK_EQ_U(urdos_lsi_of_nad(printed[i].nad), printed[i].lsi_number);
    }
    /* RFU (0 0 1, 0 0 1), and NOTE 1: equal addresses but '0' are RFU. */
    CHECK_EQ_U(urdos_lsi_of_nad(0x11u), URDOS_LSI_SELECTED);
    for (i = 1u; i < 8u; i++) {
        CHECK_EQ_U(urdos_lsi_of_nad((uint8_t)((i << 4) | i)), URDOS_LSI_SELECTED);
    }
    /* b8 and b4 unused, coded '0' (Table 7.4). */
    CHECK_EQ_U(urdos_lsi_of_nad(0x80u), URDOS_LSI_SELECTED);
    CHECK_EQ_U(urdos_lsi_of_nad(0x08u), URDOS_LSI_SELECTED);
    /* Every NAD: 32 LSIs named once each, in the order of the table. */
    for (i = 0u; i < 256u; i++) {
        uint8_t n = urdos_lsi_of_nad((uint8_t)i);

        if (n != URDOS_LSI_SELECTED) {
            CHECK(n < URDOS_LSI_MAX && (numbers & (1u << n)) == 0u);
            numbers |= 1u << n;
            seen++;
            /* NOTE 2: the UICC's block on the same LSI has the addresses the other way round. */
            CHECK_EQ_U(urdos_lsi_nad_of(n), (uint8_t)(((i & 0x07u) << 4) | ((i >> 4) & 0x07u)));
        }
    }
    CHECK_EQ_U(seen, 32u);
    CHECK_EQ_U(urdos_lsi_nad_of(32u), 0u);
}

static void open_base(urdos_card *const *lses, uint8_t count, bool used)
{
    CHECK(urdos_lsi_init(&lsi, lses, count));
    urdos_lsi_power(&lsi, false, used);
}

/* Table 11.34c, page 139, row by row, on one LSE; and every P1 that is RFU. */
static void test_manage_lsi_one(void)
{
    urdos_card *lses[1];
    uint8_t atr[URDOS_ATR_MAX];
    size_t atr_len;
    char hex[80];
    unsigned p1;
    unsigned i;

    fresh();
    lses[0] = &card;
    CHECK(!urdos_lsi_init(&lsi, lses, 0u));
    CHECK(!urdos_lsi_init(&lsi, lses, URDOS_LSI_MAX + 1u));
    CHECK(!urdos_lsi_init(&lsi, NULL, 1u));
    /* LSIs not indicated for the card session: '69 85'. */
    open_base(lses, 1u, false);
    CHECK((card.interfaces & URDOS_ATR_LSI) != 0u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C040003800100"), 0x6985u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "00A4000C022FE2"), 0x9000u);
    open_base(lses, 1u, true);
    for (p1 = 0x05u; p1 <= 0xFFu; p1++) {
        sprintf(hex, "807C%02X0000", p1);
        CHECK_EQ_U(base(URDOS_LSI_SELECTED, hex), 0x6A86u);
    }
    /* Before configure LSIs, the other MANAGE LSI commands are refused (clause 11.1.25.1). */
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C0000"), 0x6985u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C010000"), 0x6985u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C030000"), 0x6985u);
    /* The shapes: select without Lc and Le (or P3 '00'), the next three with Le, configure with Lc and data. */
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C000001"), 0x6700u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C0100"), 0x6700u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C01000000"), 0x6700u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C0400"), 0x6700u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C040000"), 0x6700u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C04000003800100FF"), 0x6700u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C040103800100"), 0x6A86u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C030100"), 0x6A86u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C002000"), 0x6A86u);
    /* Configure's data: no '80', '80' twice or of two octets, a long length form, a TLV cut short: '6A 80'. */
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C040003810100"), 0x6A80u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C040006800100800100"), 0x6A80u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C04000480020000"), 0x6A80u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C0400048081010000"), 0x6A80u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C04000180"), 0x6A80u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C0400028002"), 0x6A80u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C040006800100810200"), 0x6A80u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C040006800100810100810100"), 0x6700u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C04000980010081010081010000"), 0x6A80u);
    /*
     * Tags '90' and '91' are SGP.22 v3.1's Table 6d (E3b: MEP-A1 asked, the card has MEP-B alone: '00' and 1, Table 6e
     * behind TS 102 221's TLVs); any other is passed over; the highest LSI above '1F' is '1F', then the LSEs there are.
     */
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C04000C800140900101910101A50155"), 0x610Au);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "00C000000A"), 0x9000u);
    /* Under T = 0 (lsi.t1 false) the NAD cannot name an LSI, and the terminal sent no options: '80 01 00' and Table 6e. */
    CHECK(reply_is("800100900200039101019000"));
    /* Once in a card session. */
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C040003800100"), 0x6985u);
    /* Select: LSI 0, and above the highest refused. */
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C0000"), 0x9000u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C000000"), 0x9000u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C0001"), 0x6A86u);
    /* Reset LSE: case 2, '6C' with the length, then the ATR in its '80' TLV. */
    atr_len = urdos_card_atr(&card, atr, sizeof(atr));
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C010000"), 0x6C00u | (unsigned)(2u + atr_len));
    sprintf(hex, "807C0100%02X", (unsigned)(2u + atr_len));
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, hex), 0x9000u);
    CHECK(reply_len == atr_len + 4u && reply[0] == 0x80u && reply[1] == atr_len && memcmp(&reply[2], atr, atr_len) == 0);
    /* Its ATR says LSIs are supported (Table 6.7 b1). */
    CHECK((card.interfaces & URDOS_ATR_LSI) != 0u);
    /* GET RESPONSE takes what '6C' left, as the card's own do; a shorter Le leaves the rest for '61 XX'. */
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C010000"), 0x6C00u | (unsigned)(2u + atr_len));
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "00C0000002"), 0x6100u | (unsigned)atr_len);
    CHECK(reply[0] == 0x80u && reply[1] == atr_len);
    sprintf(hex, "00C00000%02X", (unsigned)atr_len);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, hex), 0x9000u);
    CHECK(memcmp(reply, atr, atr_len) == 0);
    /* Any other command drops what waited. */
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C030000"), 0x6C03u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "00A4000C022FE2"), 0x9000u);
    CHECK(!urdos_lsi_waiting(&lsi, 0u));
    /* Retrieve SWP: '80 01 FF', no LSE has the UICC-CLF interface; assign SWP: not supported. */
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C030000"), 0x6C03u);
    CHECK(urdos_lsi_waiting(&lsi, 0u) && !urdos_lsi_waiting(&lsi, 1u));
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C030003"), 0x9000u);
    CHECK(reply_is("8001FF9000"));
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C020000"), 0x6A81u);
    /* The T = 0 port's direction of P3: Lc for configure only. */
    CHECK(!urdos_lsi_p3_is_le(&lsi, (const uint8_t *)"\x80\x7C\x04\x00\x03"));
    for (i = 0u; i < 4u; i++) {
        uint8_t header[5] = { 0x80u, 0x7Cu, (uint8_t)i, 0x00u, 0x00u };

        CHECK(urdos_lsi_p3_is_le(&lsi, header));
    }
    CHECK(urdos_lsi_p3_is_le(&lsi, (const uint8_t *)"\x00\xB0\x00\x00\x0A"));
    CHECK(!urdos_lsi_p3_is_le(&lsi, (const uint8_t *)"\x00\xA4\x00\x0C\x02"));
    /* A physical reset forgets the configuration; a powered-off base answers nothing. */
    urdos_lsi_power(&lsi, false, true);
    CHECK(!lsi.configured && lsi.selected == 0u && lsi.swp == URDOS_LSI_SWP_NONE);
    urdos_lsi_power_off(&lsi);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C0000"), 0u);
    /* Pre-agreed (clause 7.5): configured from the start, every LSE. */
    lsi.preagreed = true;
    urdos_lsi_power(&lsi, true, true);
    CHECK(lsi.configured && lsi.highest == 0u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C0000"), 0x9000u);
}

/* Table 11.34d, page 139: b1 under T = 1; the RFU bits; the absent TLV. */
static void test_options(void)
{
    urdos_card *lses[1];
    static const struct {
        const char *command;
        const char *response;
        bool nad;
    } rows[] = {
        { "807C040006800100810101", "8001008101019000", true },
        { "807C0400068001008101FF", "8001008101019000", true },
        { "807C040006800100810100", "8001008101009000", false },
        { "807C0400068001008101FE", "8001008101009000", false },
        { "807C040003800100", "8001008101019000", false },
    };
    unsigned i;

    for (i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        fresh();
        lses[0] = &card;
        open_base(lses, 1u, true);
        lsi.t1 = true;
        CHECK_EQ_U((base(URDOS_LSI_SELECTED, rows[i].command) >> 8), 0x61u);
        CHECK_EQ_U(base(URDOS_LSI_SELECTED, "00C0000000") >> 8, 0x6Cu);
        CHECK_EQ_U(base(URDOS_LSI_SELECTED, "00C0000006"), 0x9000u);
        CHECK(reply_is(rows[i].response));
        CHECK(lsi.nad == rows[i].nad);
        /* With the NAD in use, select LSI is not for the terminal; reset goes on the LSI P2 names. */
        if (lsi.nad) {
            CHECK_EQ_U(base(0u, "807C0000"), 0x6985u);
            CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C010000"), 0x6985u);
            CHECK_EQ_U(base(0u, "807C010000") >> 8, 0x6Cu);
            CHECK(urdos_lsi_nad_valid(&lsi, 0x00u) && !urdos_lsi_nad_valid(&lsi, 0x10u));
        } else {
            CHECK(urdos_lsi_nad_valid(&lsi, 0x00u) && !urdos_lsi_nad_valid(&lsi, 0x10u) && !urdos_lsi_nad_valid(&lsi, 0x01u));
        }
    }
}

/* Two LSEs: each its own file system, selection and security status (clauses 8.10 and 9.6); a reset of one leaves the other. */
static void test_two_lses(void)
{
    urdos_card *lses[2];

    fresh();
    lses[0] = &card;
    lses[1] = t1_second_lse();
    open_base(lses, 2u, true);
    /* Before configure LSIs a command on LSI 1 is refused (clause 7.5). */
    CHECK_EQ_U(base(1u, "00A4000C022FE2"), 0x6985u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C04000380011F"), 0x6103u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "00C0000003"), 0x9000u);
    CHECK(reply_is("8001019000"));
    /* LSE 0: EF.ICCID selected and read. */
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "00A4000C022FE2"), 0x9000u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "00B000000A"), 0x9000u);
    /* LSE 1: nothing selected there, READ BINARY has no EF. */
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C0001"), 0x9000u);
    CHECK(base(URDOS_LSI_SELECTED, "00B000000A") != 0x9000u);
    CHECK_EQ_U(lsi.last, 1u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "00A4000C022FE2"), 0x9000u);
    /* Reset LSE 1: selected, its selection gone, LSE 0's kept. */
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C010100") >> 8, 0x6Cu);
    CHECK(base(URDOS_LSI_SELECTED, "00B000000A") != 0x9000u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C0000"), 0x9000u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "00B000000A"), 0x9000u);
    /* A NAD's LSI overrides the selected one, LSIs beyond the LSEs refused. */
    CHECK_EQ_U(base(1u, "00B000000A") == 0x9000u, 0u);
    CHECK_EQ_U(base(URDOS_LSI_SELECTED, "807C0002"), 0x6A86u);
    /* The response data waits where it was made: on LSE 1's channel 0 after its SELECT. */
    CHECK_EQ_U(base(1u, "00A40004022FE2") >> 8, 0x61u);
    CHECK(urdos_lsi_waiting(&lsi, 0u) && !urdos_lsi_waiting(&lsi, 1u));
}

void test_lsi(void);
void test_lsi(void)
{
    test_nad_encoding();
    test_manage_lsi_one();
    test_options();
    test_two_lses();
}
