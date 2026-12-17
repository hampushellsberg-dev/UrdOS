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
 * UrdOS tests: logical channels. TS 102 221 v18.4 clauses 8.7, 8.8, 9.4.4, 10.3, 11.1.17 and
 * 12.1.1.1, and the procedures of TS 102 230-2 v17.5 clause 6.6.8 step by step.
 */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/atr.h"

#define USIM "A0000000871002FF49FF0589"
#define ADM1 "3535353535353535"
#define PIN1 "30303030FFFFFFFF"
#define PIN2 "39393939FFFFFFFF"
/* TERMINAL CAPABILITY with the extended logical channels object, tag '81' (clause 11.1.19.2.2). */
#define WITH_EXTENDED "80 AA 00 00 04 A9028100"

/* MANAGE CHANNEL with P1 = '00' on a channel: the number the card assigned, 0 when it gave none. */
static uint8_t open_from(uint8_t channel)
{
    unsigned sw = run_on(channel, "00 70 00 00 01");

    CHECK_EQ_U(sw, 0x9000);
    if (sw != 0x9000 || out_len != 3u) {
        return 0u;
    }
    return out[0];
}

/* STATUS with no data returned: '90 00' on a channel that is open. */
static unsigned status_on(uint8_t channel)
{
    return run_on(channel, "80 F2 00 0C 00");
}

/* The value of a data object in the FCP a command left in `out`; its length, 0 when it is not there. */
static size_t fcp_value(uint8_t tag, const uint8_t **value)
{
    size_t i;

    if (out_len < 4u || out[0] != 0x62u) {
        return 0u;
    }
    for (i = 2u; i + 2u <= out_len - 2u; i += 2u + out[i + 1u]) {
        if (out[i] == tag) {
            *value = &out[i + 2u];
            return out[i + 1u];
        }
    }
    return 0u;
}

/* The file identifier in the FCP that STATUS with P2 = '00' gives on a channel. */
static unsigned status_fid(uint8_t channel)
{
    const uint8_t *value = NULL;
    uint8_t apdu[5] = { 0x80, 0xF2, 0x00, 0x00, 0x00 };
    char hex[16];
    unsigned sw = run_on(channel, "80 F2 00 00 00");

    if ((sw & 0xFF00u) == 0x6C00u) {
        apdu[4] = (uint8_t)(sw & 0xFFu);
        snprintf(hex, sizeof(hex), "%02X%02X%02X%02X%02X", apdu[0], apdu[1], apdu[2], apdu[3], apdu[4]);
        sw = run_on(channel, hex);
    }
    if (sw != 0x9000 || fcp_value(0x83u, &value) != 2u) {
        return 0u;
    }
    return ((unsigned)value[0] << 8) | value[1];
}

/* A command that returns an FCP, with the GET RESPONSE on the same channel; true when the FCP names this DF. */
static bool fcp_names(uint8_t channel, const char *command, const char *df_name_hex)
{
    const uint8_t *value = NULL;
    uint8_t name[16];
    size_t n = hex_bytes(df_name_hex, name, sizeof(name));
    char hex[16];
    unsigned sw = run_on(channel, command);

    if ((sw & 0xFF00u) == 0x6100u || (sw & 0xFF00u) == 0x6C00u) {
        snprintf(hex, sizeof(hex), "%s%02X", (sw & 0xFF00u) == 0x6100u ? "00C00000" : "80F20000", sw & 0xFFu);
        sw = run_on(channel, hex);
    }
    return sw == 0x9000 && fcp_value(0x84u, &value) == n && memcmp(value, name, n) == 0;
}

/* ---- clause 6.6.8.1: a card without logical channels ---- */
static void test_no_channels(void)
{
    urdos_features one = urdos_build_features;
    uint8_t atr[URDOS_ATR_MAX];
    size_t n;

    one.logical_channels = 1u;
    fresh();
    urdos_card_init(&card, &one, &ref_fs);
    urdos_card_power_on(&card);
    /* Step 2: the third software function byte, when present, says that there are no logical channels. */
    n = urdos_card_atr(&card, atr, sizeof(atr));
    /* A plain image: no platform, so no TB3 (the eUICC's functions, core/src/card.c). */
    CHECK_EQ_U(n, 14);
    CHECK_EQ_U(atr[9], 0x73);
    CHECK_EQ_U(atr[12], 0x00);
    /*
     * Steps 3 and 4: MANAGE CHANNEL (OPEN) gets "an error code appropriate to the command": '68 81',
     * GP CIC v2.1 clause 5.10.2 for a card with the basic channel only, before P1 is looked at.
     */
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x6881);
    CHECK_EQ_U(run_hex("00 70 80 01"), 0x6881);
    CHECK_EQ_U(run_hex("00 70 40 00 01"), 0x6881);
    CHECK_EQ_U(card.channels_open, 0x00000001u);
    /* Steps 5 to 10: STATUS on channels 1, 2 and 3 gets an error. */
    CHECK_EQ_U(status_on(1), 0x6881);
    CHECK_EQ_U(status_on(2), 0x6881);
    CHECK_EQ_U(status_on(3), 0x6881);
    CHECK_EQ_U(status_on(0), 0x9000);
}

/* ---- clause 6.6.8.2: basic behaviour ---- */
static void test_basic_behaviour(void)
{
    urdos_features four = urdos_build_features;
    uint8_t atr[URDOS_ATR_MAX];
    uint8_t a;
    uint8_t b;
    unsigned i;

    /* Procedure 1. Steps 1 and 2: the ATR says channels, numbers assigned by the card, and how many. */
    fresh();
    CHECK_EQ_U(urdos_card_atr(&card, atr, sizeof(atr)), 14);
    CHECK_EQ_U(atr[9], 0x73);
    CHECK_EQ_U(atr[12] & 0x18u, 0x10); /* by the card, not by the terminal */
    CHECK_EQ_U(atr[12] & 0x07u, 0x07); /* "more than 8" (Annex D example 2) */
    /* Step 3: more than 4 channels in the ATR, so the terminal says that it has the extended classes. */
    CHECK_EQ_U(run_hex(WITH_EXTENDED), 0x9000);
    /* Steps 4 and 5: the basic channel cannot be closed; '00' names no channel to close (GP CIC v2.1 clause 5.10.2.2). */
    CHECK_EQ_U(run_hex("00 70 80 00"), 0x6A81);
    /* Steps 6 to 13. */
    CHECK_EQ_U(status_on(0), 0x9000);
    CHECK_EQ_U(status_on(1), 0x6881);
    CHECK_EQ_U(status_on(2), 0x6881);
    CHECK_EQ_U(status_on(3), 0x6881);
    /* Steps 14 to 23: seven channels, then up to twelve more. The numbers come in order, 1 to 3 first. */
    for (i = 1; i <= 19u; i++) {
        a = open_from(0);
        CHECK_EQ_U(a, i);
        CHECK_EQ_U(status_on(a), 0x9000);
    }
    /* Steps 24 and 25: one more is an error, and nothing changed. */
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x6A81);
    CHECK_EQ_U(card.channels_open, 0x000FFFFFu);
    /* Steps 26 to 30: each is closed, and is then no channel. */
    for (i = 1; i <= 19u; i++) {
        char close[16];

        snprintf(close, sizeof(close), "00 70 80 %02X", i);
        CHECK_EQ_U(run_hex(close), 0x9000);
        CHECK_EQ_U(status_on((uint8_t)i), 0x6881);
    }
    CHECK_EQ_U(card.channels_open, 0x00000001u);

    /* Procedure 2: a channel opened from a channel, and a reset. */
    urdos_card_reset(&card);
    a = open_from(0);
    CHECK_EQ_U(status_on(a), 0x9000);
    b = open_from(a);
    CHECK(b != 0u && b != a);
    CHECK_EQ_U(status_on(b), 0x9000);
    urdos_card_reset(&card);
    CHECK_EQ_U(status_on(a), 0x6881);
    CHECK_EQ_U(status_on(b), 0x6881);
    CHECK_EQ_U(status_on(0), 0x9000);
    /* Deactivation closes them too. */
    a = open_from(0);
    urdos_card_power_off(&card);
    urdos_card_power_on(&card);
    CHECK_EQ_U(status_on(a), 0x6881);

    /*
     * Clause 11.1.17.1: without TERMINAL CAPABILITY and its tag '81', "the UICC shall not open
     * more than 3 logical channels in addition to the basic channel".
     */
    fresh();
    CHECK_EQ_U(open_from(0), 1);
    CHECK_EQ_U(open_from(0), 2);
    CHECK_EQ_U(open_from(0), 3);
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x6A81);
    /* The same for a terminal that declared itself without that object. */
    fresh();
    CHECK_EQ_U(run_hex("80 AA 00 00 05 A903830101"), 0x9000);
    CHECK_EQ_U(open_from(0), 1);
    CHECK_EQ_U(open_from(0), 2);
    CHECK_EQ_U(open_from(0), 3);
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x6A81);
    /* Said later in the session, the fourth opens. */
    CHECK_EQ_U(run_hex(WITH_EXTENDED), 0x9000);
    CHECK_EQ_U(open_from(0), 4);
    CHECK_EQ_U(status_on(4), 0x9000);
    /* A card with four channels has no fifth, whatever the terminal says; its ATR gives the number. */
    four.logical_channels = 4u;
    fresh();
    urdos_card_init(&card, &four, &ref_fs);
    urdos_card_power_on(&card);
    CHECK_EQ_U(urdos_card_atr(&card, atr, sizeof(atr)), 14);
    CHECK_EQ_U(atr[12], 0x13);
    CHECK_EQ_U(run_hex(WITH_EXTENDED), 0x9000);
    CHECK_EQ_U(open_from(0), 1);
    CHECK_EQ_U(open_from(0), 2);
    CHECK_EQ_U(open_from(0), 3);
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x6A81);
    CHECK_EQ_U(status_on(4), 0x6881);
    /*
     * GP CIC v2.1 clause 5.10.2.2: a number "not supported by the implementation" is '6A81', one it has but that is
     * not open '6200'. This card has 1 to 3 only, the terminal's word for 4 to 19 notwithstanding.
     */
    CHECK_EQ_U(run_hex("00 70 80 04"), 0x6A81);
    CHECK_EQ_U(run_hex("00 70 80 13"), 0x6A81);
    CHECK_EQ_U(run_hex("00 70 80 03"), 0x9000);
    CHECK_EQ_U(run_hex("00 70 80 03"), 0x6200);
    CHECK_EQ_U(card.channels_open, 0x00000007u);
}

/* ---- clause 6.6.8.3: opening from the basic channel ---- */
static void test_open_from_basic(void)
{
    uint8_t a;

    fresh();
    /* Steps 2 to 6. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F06"), 0x9000);
    CHECK_EQ_U(status_fid(0), 0x7F10);
    /* Steps 7 to 10: the new channel has the MF. */
    a = open_from(0);
    CHECK_EQ_U(status_fid(a), 0x3F00);
    /* Steps 11 and 12: and no current EF. */
    CHECK_EQ_U(run_on(a, "00 B2 01 04 18"), 0x6986);
    /* Steps 13 and 14: and no application. */
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 7FFF"), 0x6A82);
    /* The basic channel is where it was. */
    CHECK_EQ_U(status_fid(0), 0x7F10);
    CHECK_EQ_U(run_hex("00 B2 01 04 18"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x9000);
}

/*
 * ---- clause 6.6.8.4: opening from a channel that is not the basic one ----
 * Clause 6.6.8.4.2 gives the initial condition of clause 6.6.8.5, the MF and the application
 * not shareable. With it step 2 cannot open a channel (TS 102 221 clause 8.7, and steps 2 and 3
 * of clause 6.6.8.5 say so themselves). The steps are run on the shareable image.
 */
static void test_open_from_other(void)
{
    uint8_t a;
    uint8_t b;

    fresh();
    /* Steps 2 to 6. */
    a = open_from(0);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 08 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 6F06"), 0x9000);
    /* Steps 7 to 10: the new channel has the directory of the one it was opened from. */
    b = open_from(a);
    CHECK(b != 0u && b != a);
    CHECK_EQ_U(status_fid(b), 0x7F10);
    /* Steps 11 and 12: no EF. */
    CHECK_EQ_U(run_on(b, "00 B2 00 02 18"), 0x6986);
    /* Steps 13 and 14: and its application. */
    CHECK(fcp_names(b, "00 A4 00 04 02 7FFF", USIM));
    /* Steps 15 to 22: a channel opened from one that has no application has none. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    a = open_from(0);
    b = open_from(a);
    CHECK_EQ_U(run_on(b, "00 A4 00 0C 02 7FFF"), 0x6A82);
    CHECK_EQ_U(status_fid(b), 0x3F00);
}

/* ---- clause 6.6.8.5: opening on files that are not shareable ---- */
static void test_open_not_shareable(void)
{
    uint8_t a;
    uint8_t b;

    fresh_with(TEST_IMAGE_MF_AND_USIM_ALONE);
    /* Steps 2 to 9. */
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x6985);
    CHECK_EQ_U(status_on(1), 0x6881);
    CHECK_EQ_U(status_on(2), 0x6881);
    CHECK_EQ_U(status_on(3), 0x6881);
    /* Steps 10 to 18: with the application selected the new channel would still get the MF. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x6985);
    CHECK_EQ_U(status_on(1), 0x6881);
    CHECK_EQ_U(status_on(2), 0x6881);
    CHECK_EQ_U(status_on(3), 0x6881);
    CHECK_EQ_U(card.channels_open, 0x00000001u);

    /* From another channel it is that channel's directory and application the new one would get. */
    fresh();
    a = open_from(0);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 5F3D"), 0x9000); /* a directory that is not shareable */
    CHECK_EQ_U(run_on(a, "00 70 00 00 01"), 0x6985);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 7FFF"), 0x9000);
    b = open_from(a);
    CHECK_EQ_U(status_on(b), 0x9000);
    fresh_with(TEST_IMAGE_SOME_ALONE);
    a = open_from(0);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 08 0C 02 2FE2"), 0x9000);  /* the MF is the directory, the USIM still the application */
    CHECK_EQ_U(run_on(a, "00 70 00 00 01"), 0x6985);
    CHECK_EQ_U(card.channels_open, 0x00000003u);
}

/* ---- clause 6.6.8.6: logical channels and shareable files ---- */
static void test_shareable_files(void)
{
    uint8_t first[24];
    uint8_t a;

    /* Procedure 1: EF.ARR under the MF, DF.TELECOM and the USIM are not shareable. */
    fresh_with(TEST_IMAGE_SOME_ALONE);
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 7F10"), 0x9000);
    a = open_from(0);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2F06"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 2F06"), 0x6985);
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 08 0C 02 7F10"), 0x6985);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x6985);
    /* What the refused channel had selected is what it still has. */
    CHECK_EQ_U(status_fid(a), 0x3F00);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 7FFF"), 0x6A82);

    /* Procedure 2: all of them shareable. */
    fresh();
    a = open_from(0);
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F06"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 00 02 18"), 0x9000);
    CHECK_EQ_U(out_len, 26);
    memcpy(first, out, sizeof(first));
    CHECK_EQ_U(run_on(a, "00 A4 08 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 6F06"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 B2 00 02 18"), 0x9000);
    CHECK(out_len == 26u && memcmp(out, first, sizeof(first)) == 0);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK(fcp_names(0, "80 F2 00 00 00", USIM));
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK(fcp_names(a, "80 F2 00 00 00", USIM));
}

/* ---- clause 6.6.8.7: command interdependencies ---- */
static void test_interdependencies(void)
{
    uint8_t first[24];
    uint8_t a;

    fresh();
    /* Steps 2 to 5. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F06"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 00 02 18"), 0x9000);
    CHECK_EQ_U(out_len, 26);
    memcpy(first, out, sizeof(first));
    /* Steps 6 to 11: what one channel selects leaves the record pointer of the other. */
    a = open_from(0);
    CHECK_EQ_U(run_on(a, "00 A4 08 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 6F06"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 00 04 18"), 0x9000);
    CHECK(out_len == 26u && memcmp(out, first, sizeof(first)) == 0);
    /* Steps 12 to 14: another EF there (the one DF.TELECOM has besides its rules). */
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 6F3B"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 00 04 18"), 0x9000);
    CHECK(out_len == 26u && memcmp(out, first, sizeof(first)) == 0);
    /* Steps 15 to 17. */
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(status_fid(0), 0x7F10);
    /* Steps 18 to 24: an application on the other channel is none on this one. */
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(status_fid(0), 0x7F10);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x6A82);
    CHECK_EQ_U(run_hex("00 B2 00 04 18"), 0x9000);
    CHECK(out_len == 26u && memcmp(out, first, sizeof(first)) == 0);
    /* Steps 25 to 28: and ending it there does not end it here. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 04 4C 0C " USIM), 0x9000);
    CHECK(fcp_names(0, "80 F2 00 00 00", USIM));
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 7FFF"), 0x6A82);

    /* Steps 29 to 36: an EF selected on one channel is none on the other. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 7F10"), 0x9000);
    a = open_from(0);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F06"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 00 02 18"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 B2 00 02 18"), 0x6986);

    /*
     * Steps 37 to 54: one record file on two channels, each with its own record pointer. The
     * file is EF_LF_1 of clause 4.5.2.2.3 with its content, which the procedure reads as EF.FDN.
     */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    a = open_from(0);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 6F0B"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 00 02 14"), 0x9000);
    CHECK(out_len == 22u && memcmp(out, "\xA0\xA1\xA2\xB0\xB1\xB2\xA0\xA1\xA2\xA0", 10) == 0);
    CHECK_EQ_U(run_on(a, "00 B2 00 02 14"), 0x9000);
    CHECK(out_len == 22u && memcmp(out, "\xA0\xA1\xA2\xB0\xB1\xB2\xA0\xA1\xA2\xA0", 10) == 0);
    CHECK_EQ_U(run_hex("00 B2 00 04 14"), 0x9000);
    CHECK(out_len == 22u && memcmp(out, "\xA0\xA1\xA2\xB0\xB1\xB2\xA0\xA1\xA2\xA0", 10) == 0);
    CHECK_EQ_U(run_on(a, "00 B2 00 02 14"), 0x9000);
    CHECK(out_len == 22u && memcmp(out, "\xB0\xB1\xB2\xA0\xA1\xA2\xA0\xA1\xA2\xB0", 10) == 0);
    CHECK_EQ_U(run_hex("00 B2 00 04 14"), 0x9000);
    CHECK(out_len == 22u && memcmp(out, "\xA0\xA1\xA2\xB0\xB1\xB2\xA0\xA1\xA2\xA0", 10) == 0);
}

/* ---- clause 6.6.8.8: consistency of file updates ---- */
static void test_update_consistency(void)
{
    uint8_t a;

    fresh();
    /* Steps 2 to 8. The record file is EF_SFI of clause 6.9.1.7.2, the transparent one the IMSI. */
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    a = open_from(0);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F4F"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 6F4F"), 0x9000);
    /* Steps 9 to 15: a record updated on one channel is the record read on the other. */
    CHECK_EQ_U(run_hex("00 B2 00 02 08"), 0x9000);
    CHECK(data_is("21F2FF5445535400"));
    CHECK_EQ_U(run_on(a, "00 B2 00 02 08"), 0x9000);
    CHECK(data_is("21F2FF5445535400"));
    CHECK_EQ_U(run_on(a, "00 DC 00 04 08 C1C1C1C1C1C1C1C1"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 00 04 08"), 0x9000);
    CHECK(data_is("C1C1C1C1C1C1C1C1"));
    /* Steps 16 to 24: and the same for a transparent file. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 09"), 0x9000);
    CHECK(data_is("080910101032547698"));
    CHECK_EQ_U(run_on(a, "00 B0 00 00 09"), 0x9000);
    CHECK(data_is("080910101032547698"));
    CHECK_EQ_U(run_on(a, "00 D6 00 00 09 FFFFFFFFFFFFFFFF00"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 09"), 0x9000);
    CHECK(data_is("FFFFFFFFFFFFFFFF00"));
}

/*
 * ---- MANAGE CHANNEL itself: Tables 11.19 and 11.20, the lengths, and which number is given ----
 * The words where TS 102 221 v18.4 clause 11.1.17 names none are GP CIC v2.1 clause 5.10.2's.
 */
static void test_manage_channel(void)
{
    static const uint8_t bad_p1[] = { 0x01u, 0x40u, 0x7Fu, 0x81u, 0xC0u, 0xFFu };
    size_t i;

    fresh();
    /* CIC v2.1 clause 5.10.2.1: "a value other than '00' or '80'", '6A81', whatever P2 and the length are. */
    for (i = 0; i < sizeof(bad_p1); i++) {
        CHECK_EQ_U(RUN(0x00, 0x70, bad_p1[i], 0x00, 0x01), 0x6A81);
        CHECK_EQ_U(RUN(0x00, 0x70, bad_p1[i], 0x01), 0x6A81);
        CHECK_EQ_U(RUN(0x00, 0x70, bad_p1[i], 0x00), 0x6A81);
    }
    /*
     * Open: the UICC assigns the number, so P2 is '00' (Table 11.20 note 2: '01' to '13' "are valid only with
     * P1='80'"); a number the terminal names is a function the card does not have, '6A81', before the length.
     */
    CHECK_EQ_U(run_hex("00 70 00 01 01"), 0x6A81);
    CHECK_EQ_U(run_hex("00 70 00 13 01"), 0x6A81);
    CHECK_EQ_U(run_hex("00 70 00 14 01"), 0x6A81);
    CHECK_EQ_U(run_hex("00 70 00 FF 01"), 0x6A81);
    CHECK_EQ_U(run_hex("00 70 00 01"), 0x6A81);
    CHECK_EQ_U(run_hex("00 70 00 00"), 0x6700);
    CHECK_EQ_U(run_hex("00 70 00 00 00"), 0x6C01);
    CHECK_EQ_U(run_hex("00 70 00 00 02"), 0x6C01);
    CHECK_EQ_U(run_hex("00 70 00 00 01 00"), 0x6700);
    /* None of these opened anything. */
    CHECK_EQ_U(card.channels_open, 0x00000001u);
    CHECK_EQ_U(open_from(0), 1);
    CHECK_EQ_U(open_from(0), 2);
    CHECK_EQ_U(open_from(0), 3);
    /*
     * Close: '01' to '13' name a channel; there is no data and no Le; it has to be open. CIC v2.1 clause 5.10.2.2: a
     * number that is invalid or not supported '6A81', before the length; one that is not open '6200', after it.
     */
    CHECK_EQ_U(run_hex("00 70 80 00"), 0x6A81);
    CHECK_EQ_U(run_hex("00 70 80 14"), 0x6A81);
    CHECK_EQ_U(run_hex("00 70 80 FF"), 0x6A81);
    CHECK_EQ_U(run_hex("00 70 80 00 01"), 0x6A81);
    CHECK_EQ_U(run_hex("00 70 80 14 01"), 0x6A81);
    CHECK_EQ_U(run_hex("00 70 80 04"), 0x6200);       /* a channel this card has, never opened */
    CHECK_EQ_U(run_hex("00 70 80 13"), 0x6200);
    CHECK_EQ_U(run_hex("00 70 80 04 01"), 0x6700);
    CHECK_EQ_U(run_hex("00 70 80 02 01"), 0x6700);
    CHECK_EQ_U(run_hex("00 70 80 02 01 00"), 0x6700);
    CHECK_EQ_U(card.channels_open, 0x0000000Fu);
    CHECK_EQ_U(status_on(2), 0x9000);
    CHECK_EQ_U(run_hex("00 70 80 02"), 0x9000);       /* a header alone */
    CHECK_EQ_U(run_hex("00 70 80 02"), 0x6200);       /* closed already */
    CHECK_EQ_U(card.channels_open, 0x0000000Bu);
    CHECK_EQ_U(status_on(2), 0x6881);
    /* "When a channel has been successfully closed, the channel can be reassigned": the lowest free number. */
    CHECK_EQ_U(open_from(0), 2);
    CHECK_EQ_U(run_hex("00 70 80 01 00"), 0x9000);    /* the header with P3 = '00', as T=0 sends a case 1 command */
    CHECK_EQ_U(open_from(3), 1);
    /* A channel closes another, and itself; on a channel that is not open there is no command at all. */
    CHECK_EQ_U(run_on(3, "00 70 80 02"), 0x9000);
    CHECK_EQ_U(run_on(3, "00 70 80 03"), 0x9000);
    CHECK_EQ_U(run_on(3, "00 70 80 01"), 0x6881);
    CHECK_EQ_U(run_on(3, "00 70 00 00 01"), 0x6881);
    CHECK_EQ_U(run_on(2, "00 A4 00 0C 02 3F00"), 0x6881);
    CHECK_EQ_U(card.channels_open, 0x00000003u);
    /* A channel opened again starts as Table 8.3 says, not where its number was last. */
    CHECK_EQ_U(run_on(1, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(1, "00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(run_on(1, "00 70 80 01"), 0x9000);
    CHECK_EQ_U(open_from(0), 1);
    CHECK_EQ_U(status_fid(1), 0x3F00);
    CHECK_EQ_U(run_on(1, "00 B0 00 00 09"), 0x6986);
    CHECK_EQ_U(run_on(1, "00 A4 00 0C 02 7FFF"), 0x6A82);

    /* The classes of Table 10.4a reach channels 4 to 19, '4X' as '0X' and 'CX' as '8X'. */
    fresh();
    CHECK_EQ_U(run_hex(WITH_EXTENDED), 0x9000);
    for (i = 1; i <= 19u; i++) {
        CHECK_EQ_U(open_from((uint8_t)(i - 1u)), i);
    }
    CHECK_EQ_U(RUN(0x40, 0xA4, 0x00, 0x0C, 0x02, 0x2F, 0xE2), 0x9000);
    CHECK_EQ_U(RUN(0x40, 0xB0, 0x00, 0x00, 0x0A), 0x9000);
    CHECK(data_is("988802214365870921F3"));
    CHECK_EQ_U(RUN(0xC0, 0xF2, 0x00, 0x0C, 0x00), 0x9000);
    CHECK_EQ_U(RUN(0x4F, 0xA4, 0x00, 0x0C, 0x02, 0x2F, 0x05), 0x9000);
    CHECK_EQ_U(RUN(0x4F, 0xB0, 0x00, 0x00, 0x02), 0x9000);
    CHECK(data_is("656E"));
    CHECK_EQ_U(RUN(0xCF, 0xF2, 0x00, 0x0C, 0x00), 0x9000);
    CHECK_EQ_U(RUN(0x40, 0xB0, 0x00, 0x00, 0x0A), 0x9000);  /* channel 4 still has its own file */
    CHECK(data_is("988802214365870921F3"));
    CHECK_EQ_U(RUN(0x4F, 0x70, 0x80, 0x04), 0x9000);
    CHECK_EQ_U(RUN(0x40, 0xB0, 0x00, 0x00, 0x0A), 0x6881);
    /* The commands of class '80' in Table 10.5 are of the basic channel alone (clause 7.4.2.1 for FETCH and TERMINAL RESPONSE). */
    CHECK_EQ_U(run_on(1, "80 12 00 00 01"), 0x6D00);
    CHECK_EQ_U(run_on(1, "80 10 00 00 04 FFFFFFFF"), 0x6D00);
    CHECK_EQ_U(run_on(5, "80 C2 00 00 02 D100"), 0x6D00);

    /* A card without files has nothing a channel could select. */
    urdos_card_init(&card, &urdos_build_features, NULL);
    urdos_card_power_on(&card);
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x6F00);
    CHECK_EQ_U(card.channels_open, 0x00000001u);
}

/* ---- GET RESPONSE belongs to its channel, the PINs to the card ---- */
static void test_across_channels(void)
{
    uint8_t a;
    unsigned sw;

    fresh();
    a = open_from(0);
    /* Clause 12.1.1.1: GET RESPONSE on another channel, and "the response is lost". */
    sw = run_on(a, "00 A4 00 04 02 2FE2");
    CHECK_EQ_U(sw & 0xFF00u, 0x6100);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu)), 0x6F00);
    CHECK_EQ_U(run_on(a, "00 C0 00 00 00"), 0x6F00);
    /* On its own channel it is there, and a command of that channel in between drops it as before. */
    sw = run_on(a, "00 A4 00 04 02 2FE2");
    CHECK_EQ_U(sw & 0xFF00u, 0x6100);
    CHECK_EQ_U(run_on(a, "00 C0 00 00 00") & 0xFF00u, 0x6C00);
    sw = run_on(a, "00 A4 00 04 02 2FE2");
    CHECK_EQ_U(status_on(a), 0x9000);
    CHECK_EQ_U(run_on(a, "00 C0 00 00 00"), 0x6F00);
    /* The same for a command of case 2 that answered '6C XX'. */
    sw = run_on(a, "80 F2 00 00 00");
    CHECK_EQ_U(sw & 0xFF00u, 0x6C00);
    CHECK_EQ_U(status_on(0), 0x9000);
    CHECK_EQ_U(run_on(a, "00 C0 00 00 00"), 0x6F00);

    /* Clause 9.4.4: "when a PIN is verified in one logical channel, it is also verified in all other channels". */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("80 32 89 00 03 000001"), 0x6982);
    CHECK_EQ_U(run_on(a, "00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(run_hex("80 32 89 00 03 000001") & 0xFF00u, 0x6100);
    /* "Also when a PIN is enabled in one logical channel it is enabled in all other channels." */
    CHECK_EQ_U(run_on(a, "00 28 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x6900);   /* enabled already: the other channel did it */
    CHECK_EQ_U(run_hex("00 26 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_on(a, "00 26 00 01 08 " PIN1), 0x6984); /* and disabled already */
    /* A reset ends the verification on every channel. */
    urdos_card_reset(&card);
    a = open_from(0);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "80 32 89 00 03 000001"), 0x6982);
    /* A local PIN is looked for from the directory of the channel that asks: PIN 2 is the USIM's. */
    CHECK_EQ_U(run_hex("00 20 00 81"), 0x6A88);
    CHECK_EQ_U(run_on(a, "00 20 00 81"), 0x63C3);
}

/* ---- clause 8.8: a file that is not shareable is one channel's at a time ---- */
static void test_exclusive_access(void)
{
    uint8_t a;
    uint8_t b;

    fresh();
    a = open_from(0);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 6F07"), 0x9000);
    /* Selected on the basic channel: no selection of it from the other, by identifier, path or SFI. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F3C"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 6F3C"), 0x6985);
    CHECK_EQ_U(run_on(a, "00 A4 08 0C 04 7FFF 6F3C"), 0x6985);
    CHECK_EQ_U(run_on(a, "00 A4 09 0C 02 6F3C"), 0x6985);
    CHECK_EQ_U(run_on(a, "00 B0 8A 00 04"), 0x6985);
    CHECK_EQ_U(run_on(a, "00 D6 8A 00 04 00000000"), 0x6985);
    /* Nor through DEACTIVATE FILE and ACTIVATE FILE, which would make it current, whatever the PINs say. */
    CHECK_EQ_U(run_on(a, "00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_on(a, "00 04 00 00 02 6F3C"), 0x6985);
    CHECK_EQ_U(run_on(a, "00 44 08 00 04 7FFF 6F3C"), 0x6985);
    /* Nor under its other name: the linked file in DF.TELECOM is the same content. */
    CHECK_EQ_U(run_on(a, "00 A4 08 0C 04 7F10 6F3D"), 0x6985);
    /* The refused channel is where it was, and the holder reads its file. */
    CHECK_EQ_U(run_on(a, "00 B0 00 00 09"), 0x9000);
    CHECK(data_is("080910101032547698"));
    CHECK_EQ_U(run_hex("00 B0 00 00 04"), 0x9000);
    CHECK(data_is("A10E0001"));
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F3C"), 0x9000); /* selecting it again is the holder's own business */
    /* It is free when the holder selects something else; then the other channel holds it. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 B0 8A 00 04"), 0x9000);
    CHECK(data_is("A10E0001"));
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F3C"), 0x6985);
    CHECK_EQ_U(run_hex("00 B0 8A 00 04"), 0x6985);
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7F10 6F3D"), 0x6985);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x9000);
    /* Held under the other name, it is not for the first either. */
    CHECK_EQ_U(run_on(a, "00 A4 08 0C 04 7F10 6F3D"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F3C"), 0x6985);
    /* A channel that is closed holds nothing. */
    {
        char close[16];

        snprintf(close, sizeof(close), "00 70 80 %02X", a);
        CHECK_EQ_U(run_hex(close), 0x9000);
    }
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F3C"), 0x9000);
    /* And a reset frees everything. */
    a = open_from(0);
    urdos_card_reset(&card);
    a = open_from(0);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 6F3C"), 0x9000);

    /* A directory: current on one channel, it is not entered from another, and neither is a file in it. */
    fresh();
    a = open_from(0);
    b = open_from(0);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(b, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 5F3D"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5F3D"), 0x6985);
    CHECK_EQ_U(run_hex("00 A4 01 0C 02 5F3D"), 0x6985);
    CHECK_EQ_U(run_on(b, "00 A4 08 0C 04 7FFF 5F3D"), 0x6985);
    CHECK_EQ_U(run_on(b, "00 A4 08 0C 06 7FFF 5F3D 4F22"), 0x6985);
    CHECK_EQ_U(run_on(b, "00 04 08 00 06 7FFF 5F3D 4F22"), 0x6985);
    /* The holder goes on inside, and takes the file. */
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 4F22"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 B2 01 04 04"), 0x9000);
    CHECK(data_is("0A0B0C0D"));
    CHECK_EQ_U(run_on(b, "00 A4 08 0C 06 7FFF 5F3D 4F22"), 0x6985);
    /* The holder leaves the directory, and the file in it with that: both are free for the next channel. */
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 7FFF"), 0x9000);
    CHECK_EQ_U(run_on(b, "00 A4 08 0C 06 7FFF 5F3D 4F22"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 5F3D"), 0x6985);
    /*
     * A DF link is another name of the DF it names (TCA v3.4.1 clause 8.3.5; register UX-94), as a linked EF is of
     * its content. '5F3E' in the USIM names '5F3D', which is not shareable: one held, the other is not entered (clause 8.8).
     */
    fresh();
    {
        urdos_file_spec spec;
        urdos_node link = URDOS_NODE_NONE;
        urdos_node again = URDOS_NODE_NONE;

        memset(&spec, 0, sizeof(spec));
        spec.kind = URDOS_FILE_DF;
        spec.fid = 0x5F3Eu;
        spec.parent = tree.usim;
        spec.lcs = 0x05u;
        spec.arr_fid = 0x6F06u;
        spec.arr_record = 1u;
        spec.link = tree.df_alone;
        CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &link), URDOS_FS_OK);
        /* A link made with the link as its directory stands in '5F3D': naming '5F3D' is a cycle, refused (urdos_fs_create). */
        spec.fid = 0x5F01u;
        spec.parent = link;
        CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &again), URDOS_FS_ERR_LINK);
        CHECK_EQ_U(urdos_fs_child(&ref_fs, tree.df_alone, 0x5F01u), URDOS_NODE_NONE);
    }
    a = open_from(0);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 5F3D"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5F3E"), 0x6985);
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7FFF 5F3E"), 0x6985);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 7FFF"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5F3E"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 5F3D"), 0x6985);
    CHECK_EQ_U(run_on(a, "00 A4 08 0C 04 7FFF 5F3E"), 0x6985);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 00 0C 02 5F3D"), 0x9000);
    /* The application that is not shareable: active on one channel, selected on no other, until its session ends there. */
    fresh_with(TEST_IMAGE_SOME_ALONE);
    a = open_from(0);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 08 0C 02 2FE2"), 0x9000);  /* its directory is the MF now, its application still the USIM */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x6985);
    CHECK_EQ_U(run_on(a, "00 A4 04 4C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(a, "00 A4 04 0C 0C " USIM), 0x6985);
}

void test_channels(void)
{
    test_no_channels();
    test_basic_behaviour();
    test_open_from_basic();
    test_open_from_other();
    test_open_not_shareable();
    test_shareable_files();
    test_interdependencies();
    test_update_consistency();
    test_manage_channel();
    test_across_channels();
    test_exclusive_access();
}
