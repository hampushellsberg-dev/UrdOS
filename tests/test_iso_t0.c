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

/* UrdOS tests: the card's side of T=0 (urdos/iso_t0.h), character by character, held to the card's own APDU answers. */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/atr.h"
#include "urdos/iso_t0.h"

static urdos_t0 t0;
static uint8_t sent[URDOS_T0_SEND_MAX];

/* The characters in order; what the card sends after the last of them (the ones before must send nothing). */
static size_t feed(const uint8_t *chars, size_t len, bool *speed)
{
    size_t i;
    size_t n = 0u;
    bool changed = false;

    for (i = 0u; i < len; i++) {
        n = urdos_t0_take(&t0, chars[i], sent, sizeof(sent), &changed);
        if (i + 1u < len && n != 0u) {
            /* An answer before the last character: the ACK of a header is the only one, and the caller asks for it. */
            break;
        }
    }
    if (speed != NULL) {
        *speed = changed;
    }
    return n;
}

/* The ATR first and the card's start after it (a port's two halves of urdos_t0_activate): the same ATR, the same card. */
static void test_atr_before_start(void)
{
    uint8_t atr[URDOS_ATR_MAX];
    uint8_t whole[URDOS_ATR_MAX];
    static const uint8_t select_ef[] = { 0x00, 0xA4, 0x00, 0x04, 0x02 };
    static const uint8_t iccid[] = { 0x2F, 0xE2 };
    size_t n;
    size_t whole_len;
    int cold;

    for (cold = 1; cold >= 0; cold--) {
        /* fresh() gives a powered card: the cold case starts from one powered off. */
        fresh();
        if (cold) {
            urdos_card_power_off(&card);
        }
        whole_len = urdos_t0_activate(&t0, &card, cold != 0, whole, sizeof(whole));
        fresh();
        if (cold) {
            urdos_card_power_off(&card);
        }
        n = urdos_t0_atr_first(&t0, &card, cold != 0, atr, sizeof(atr));
        CHECK(n == whole_len && memcmp(atr, whole, n) == 0);
        /* Nothing of the start yet: a cold card is not powered until urdos_t0_start. */
        CHECK(t0.starting && t0.cold == (cold != 0));
        if (cold) {
            CHECK(!card.powered);
        }
        urdos_t0_start(&t0);
        CHECK(!t0.starting && card.powered);
        /* A second start is no second power-on or reset: EF.ICCID stays the current EF (a reset leaves none, clause 8.4.0). */
        n = feed(select_ef, sizeof(select_ef), NULL);
        CHECK(n == 1u && sent[0] == 0xA4u);
        n = feed(iccid, sizeof(iccid), NULL);
        CHECK(n == 2u && sent[0] == 0x61u);
        CHECK(card.sel.ef != URDOS_NODE_NONE);
        urdos_t0_start(&t0);
        CHECK(card.sel.ef != URDOS_NODE_NONE);
        CHECK(urdos_t0_between(&t0));
    }
}

static void test_activation_and_pps(void)
{
    uint8_t atr[URDOS_ATR_MAX];
    uint8_t direct[URDOS_ATR_MAX];
    size_t n;
    bool speed = false;
    static const uint8_t pps_512_16[] = { 0xFF, 0x10, 0x95, 0x7A };
    static const uint8_t pps_512_8[] = { 0xFF, 0x10, 0x94, 0x7B };
    static const uint8_t pps_other[] = { 0xFF, 0x10, 0x18, 0xF7 };
    static const uint8_t pps_none[] = { 0xFF, 0x00, 0xFF };
    static const uint8_t pps_bad[] = { 0xFF, 0x10, 0x95, 0x7B };

    fresh();
    n = urdos_t0_activate(&t0, &card, true, atr, sizeof(atr));
    CHECK(n > 2u && n == urdos_card_atr(&card, direct, sizeof(direct)) && memcmp(atr, direct, n) == 0);
    CHECK_EQ_U(urdos_t0_etu_clocks(&t0), 372u);
    /* TS 102 230-1 v17.3 clause 6.5.4: request and response "FF 10 95 7A"; then 512 / 16 = 32 clock cycles an etu. */
    n = feed(pps_512_16, sizeof(pps_512_16), &speed);
    CHECK(n == 4u && memcmp(sent, pps_512_16, 4u) == 0 && speed);
    CHECK_EQ_U(urdos_t0_etu_clocks(&t0), 32u);
    (void)urdos_t0_activate(&t0, &card, false, atr, sizeof(atr));
    n = feed(pps_512_8, sizeof(pps_512_8), &speed);
    CHECK(n == 4u && memcmp(sent, pps_512_8, 4u) == 0 && speed);
    CHECK_EQ_U(urdos_t0_etu_clocks(&t0), 64u);
    /* A pair the card does not offer: PPS0 alone in the answer, (372, 1) kept. */
    (void)urdos_t0_activate(&t0, &card, false, atr, sizeof(atr));
    n = feed(pps_other, sizeof(pps_other), &speed);
    CHECK(n == 3u && sent[0] == 0xFFu && sent[1] == 0x00u && sent[2] == 0xFFu && !speed);
    CHECK_EQ_U(urdos_t0_etu_clocks(&t0), 372u);
    (void)urdos_t0_activate(&t0, &card, false, atr, sizeof(atr));
    n = feed(pps_none, sizeof(pps_none), &speed);
    CHECK(n == 3u && memcmp(sent, pps_none, 3u) == 0 && !speed);
    /* A card whose TA1 offers (372, 1) alone ('11', as the board's first build): '95' is answered with PPS0 alone. */
    {
        static urdos_features plain;

        plain = *card.features;
        plain.ta1 = 0x11u;
        card.features = &plain;
        (void)urdos_t0_activate(&t0, &card, false, atr, sizeof(atr));
        n = feed(pps_512_16, sizeof(pps_512_16), &speed);
        CHECK(n == 3u && sent[1] == 0x00u && !speed);
        CHECK_EQ_U(urdos_t0_etu_clocks(&t0), 372u);
        card.features = &urdos_build_features;
    }
    /* A wrong check character: no answer. */
    (void)urdos_t0_activate(&t0, &card, false, atr, sizeof(atr));
    CHECK_EQ_U(feed(pps_bad, sizeof(pps_bad), &speed), 0u);
}

static void test_commands(void)
{
    uint8_t atr[URDOS_ATR_MAX];
    uint8_t direct[URDOS_RESPONSE_MAX + 2u];
    static const uint8_t select_mf[] = { 0x00, 0xA4, 0x00, 0x04, 0x02 };
    static const uint8_t mf[] = { 0x3F, 0x00 };
    static const uint8_t whole_select[] = { 0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00 };
    uint8_t get_response[] = { 0x00, 0xC0, 0x00, 0x00, 0x00 };
    size_t n;
    size_t fcp_len;
    uint8_t fcp[URDOS_RESPONSE_MAX];

    fresh();
    (void)urdos_t0_activate(&t0, &card, true, atr, sizeof(atr));
    /* SELECT: P3 is Lc, so the ACK (the INS) after the header, then the data, then '61 xx' (clause 7.2.2.3.1). */
    CHECK(urdos_t0_between(&t0));
    n = feed(select_mf, sizeof(select_mf), NULL);
    CHECK(n == 1u && sent[0] == 0xA4u && !urdos_t0_between(&t0));
    CHECK(!t0.done);
    n = feed(mf, sizeof(mf), NULL);
    CHECK(n == 2u && sent[0] == 0x61u);
    CHECK(t0.done && t0.done_len == 7u && memcmp(t0.apdu, whole_select, 7u) == 0);
    CHECK(urdos_t0_between(&t0));
    get_response[4] = sent[1];
    /* GET RESPONSE: P3 is Le: the ACK, the FCP, '90 00'. */
    n = feed(get_response, sizeof(get_response), NULL);
    CHECK(n == 1u + get_response[4] + 2u && sent[0] == 0xC0u && sent[n - 2u] == 0x90u && sent[n - 1u] == 0x00u);
    fcp_len = (n > 3u) ? n - 3u : 0u;
    memcpy(fcp, &sent[1], fcp_len);
    /* The same from the card at APDU level, on a fresh card. */
    fresh();
    urdos_card_power_on(&card);
    n = urdos_card_apdu(&card, whole_select, sizeof(whole_select), direct, sizeof(direct));
    CHECK(n == 2u && direct[0] == 0x61u && direct[1] == get_response[4]);
    n = urdos_card_apdu(&card, get_response, sizeof(get_response), direct, sizeof(direct));
    CHECK(n == fcp_len + 2u && memcmp(direct, fcp, fcp_len) == 0);
    /* After a command the card is no longer negotiable: 'FF' is a class byte, and refused as one. */
    (void)urdos_t0_activate(&t0, &card, true, atr, sizeof(atr));
    {
        static const uint8_t status[] = { 0x80, 0xF2, 0x00, 0x0C, 0x00 };
        static const uint8_t ff[] = { 0xFF, 0xA4, 0x00, 0x04, 0x00 };

        n = feed(status, sizeof(status), NULL);
        CHECK(n >= 2u && sent[n - 2u] == 0x90u);
        n = feed(ff, sizeof(ff), NULL);
        CHECK(n == 2u && sent[0] == 0x6Eu);
    }
}

/* Every instruction under '00' and '80': where the card says P3 is Lc, the header alone with P3 '05' is a wrong length. */
static void test_direction_agrees(void)
{
    static const uint8_t classes[2] = { 0x00, 0x80 };
    uint8_t header[5];
    uint8_t answer[URDOS_RESPONSE_MAX + 2u];
    unsigned c;
    unsigned ins;
    unsigned lc_rows = 0u;

    for (c = 0u; c < 2u; c++) {
        for (ins = 0u; ins < 256u; ins++) {
            size_t n;

            fresh();
            urdos_card_power_on(&card);
            header[0] = classes[c];
            header[1] = (uint8_t)ins;
            header[2] = 0x00u;
            header[3] = 0x00u;
            header[4] = 0x05u;
            if (urdos_card_p3_is_le(&card, header)) {
                continue;
            }
            lc_rows++;
            n = urdos_card_apdu(&card, header, sizeof(header), answer, sizeof(answer));
            CHECK(n == 2u && answer[0] == 0x67u && answer[1] == 0x00u);
        }
    }
    CHECK(lc_rows > 10u);
}

/*
 * The ATR from a board's features before there is a card (urdos_t0_atr_offer), a PPS
 * answered from that ATR's offer, a header that comes whole held until the card is bound
 * (NULL procedure bytes are the port's), and then run as urdos_t0_take would have run it.
 */
static void test_offer_hold_resume(void)
{
    static urdos_features offer;
    uint8_t atr[URDOS_ATR_MAX];
    uint8_t built[URDOS_ATR_MAX];
    static const uint8_t pps_512_16[] = { 0xFF, 0x10, 0x95, 0x7A };
    static const uint8_t pps_none[] = { 0xFF, 0x00, 0xFF };
    /* PPS2 '82', eUICC-related functions (TS 102 221 v18.4 Table 6.7, clause 6.4): PCK = FF ^ 20 ^ 82 = 5D. */
    static const uint8_t pps2_euicc[] = { 0xFF, 0x20, 0x82, 0x5D };
    static const uint8_t select_ef[] = { 0x00, 0xA4, 0x00, 0x04, 0x02 };
    static const uint8_t iccid[] = { 0x2F, 0xE2 };
    size_t n;
    size_t i;
    bool speed = false;

    fresh();
    urdos_card_power_off(&card);
    offer = urdos_build_features;
    /* The ATR is the features' own, with no card behind it. */
    n = urdos_t0_atr_offer(&t0, &offer, true, atr, sizeof(atr));
    CHECK(n > 2u && n == urdos_atr_build(&offer, built, sizeof(built)) && memcmp(atr, built, n) == 0);
    CHECK(t0.card == NULL && t0.offer == &offer && t0.starting && t0.cold);
    CHECK_EQ_U(urdos_t0_etu_clocks(&t0), 372u);
    /* A start without a card does nothing: the start comes once the card is bound. */
    urdos_t0_start(&t0);
    CHECK(t0.starting && !card.powered);
    /* PPS: the offer's TA1 bounds it ('95' taken here), with no card. */
    n = feed(pps_512_16, sizeof(pps_512_16), &speed);
    CHECK(n == 4u && memcmp(sent, pps_512_16, 4u) == 0 && speed);
    CHECK_EQ_U(urdos_t0_etu_clocks(&t0), 32u);
    /* An offer of (372, 1) alone ('11', the Pico 2's): '95' answered with PPS0 alone, (372, 1) kept. */
    offer.ta1 = 0x11u;
    (void)urdos_t0_atr_offer(&t0, &offer, true, atr, sizeof(atr));
    n = feed(pps_512_16, sizeof(pps_512_16), &speed);
    CHECK(n == 3u && memcmp(sent, pps_none, 3u) == 0 && !speed);
    CHECK_EQ_U(urdos_t0_etu_clocks(&t0), 372u);
    /* PPS2 from the offer's first TB after T = 15: '82' with the eUICC functions offered, refused without them. */
    (void)urdos_t0_atr_offer(&t0, &offer, true, atr, sizeof(atr));
    n = feed(pps2_euicc, sizeof(pps2_euicc), &speed);
    CHECK(n == 4u && memcmp(sent, pps2_euicc, 4u) == 0);
    offer.euicc_functions = false;
    offer.secure_channel = false;
    CHECK_EQ_U(urdos_atr_global_tb(&offer, 0u), 0u);
    (void)urdos_t0_atr_offer(&t0, &offer, true, atr, sizeof(atr));
    n = feed(pps2_euicc, sizeof(pps2_euicc), &speed);
    CHECK(n == 3u && memcmp(sent, pps_none, 3u) == 0);
    offer = urdos_build_features;
    offer.ta1 = 0x11u;

    /* A header with no card: nothing sent, held after its fifth octet, and an octet more changes nothing. */
    (void)urdos_t0_atr_offer(&t0, &offer, true, atr, sizeof(atr));
    CHECK(!urdos_t0_held(&t0));
    for (i = 0u; i < sizeof(select_ef); i++) {
        CHECK_EQ_U(urdos_t0_take(&t0, select_ef[i], sent, sizeof(sent), &speed), 0u);
        CHECK(urdos_t0_held(&t0) == (i + 1u == sizeof(select_ef)));
    }
    CHECK_EQ_U(urdos_t0_take(&t0, 0x3Fu, sent, sizeof(sent), &speed), 0u);
    CHECK(urdos_t0_held(&t0) && t0.apdu_len == 5u && !t0.negotiable);
    CHECK(!card.powered);
    /* The start's take: a PPS from the offer and the header held the same, octet for octet. */
    (void)urdos_t0_atr_offer(&t0, &offer, true, atr, sizeof(atr));
    for (i = 0u; i < sizeof(pps_512_16); i++) {
        n = urdos_t0_take_offer(&t0, pps_512_16[i], sent, sizeof(sent), &speed);
        CHECK(n == ((i + 1u == sizeof(pps_512_16)) ? 3u : 0u));
    }
    CHECK(memcmp(sent, pps_none, 3u) == 0 && !speed);
    /* PPS2 '82' from the offer's TB as well: taken with the eUICC functions offered, left out without them. */
    (void)urdos_t0_atr_offer(&t0, &offer, true, atr, sizeof(atr));
    for (i = 0u, n = 0u; i < sizeof(pps2_euicc); i++) {
        n = urdos_t0_take_offer(&t0, pps2_euicc[i], sent, sizeof(sent), &speed);
    }
    CHECK(n == 4u && memcmp(sent, pps2_euicc, 4u) == 0);
    offer.euicc_functions = false;
    offer.secure_channel = false;
    (void)urdos_t0_atr_offer(&t0, &offer, true, atr, sizeof(atr));
    for (i = 0u, n = 0u; i < sizeof(pps2_euicc); i++) {
        n = urdos_t0_take_offer(&t0, pps2_euicc[i], sent, sizeof(sent), &speed);
    }
    CHECK(n == 3u && memcmp(sent, pps_none, 3u) == 0);
    offer = urdos_build_features;
    offer.ta1 = 0x11u;
    (void)urdos_t0_atr_offer(&t0, &offer, true, atr, sizeof(atr));
    for (i = 0u; i < sizeof(select_ef); i++) {
        CHECK_EQ_U(urdos_t0_take_offer(&t0, select_ef[i], sent, sizeof(sent), &speed), 0u);
        CHECK(urdos_t0_held(&t0) == (i + 1u == sizeof(select_ef)));
    }
    CHECK(urdos_t0_held(&t0) && t0.apdu_len == 5u && !t0.done);
    /* Nothing to resume before the card is bound. */
    CHECK_EQ_U(urdos_t0_resume(&t0, sent, sizeof(sent), &speed), 0u);
    CHECK(urdos_t0_held(&t0));
    /* Bound and started: the header runs as at its fifth octet, the ACK for its Lc, then the data and the answer. */
    urdos_t0_bind(&t0, &card);
    urdos_t0_start(&t0);
    CHECK(card.powered && !t0.starting);
    n = urdos_t0_resume(&t0, sent, sizeof(sent), &speed);
    CHECK(n == 1u && sent[0] == 0xA4u);
    CHECK(!urdos_t0_held(&t0));
    CHECK_EQ_U(urdos_t0_resume(&t0, sent, sizeof(sent), &speed), 0u);
    n = feed(iccid, sizeof(iccid), NULL);
    CHECK(n == 2u && sent[0] == 0x61u);
    CHECK(card.sel.ef != URDOS_NODE_NONE);
    CHECK(urdos_t0_between(&t0));
    /* A PPS is answered from the offer after the bind too: what the ATR offered stays what is taken. */
    fresh();
    (void)urdos_t0_atr_offer(&t0, &offer, false, atr, sizeof(atr));
    urdos_t0_bind(&t0, &card);
    urdos_t0_start(&t0);
    n = feed(pps_512_16, sizeof(pps_512_16), &speed);
    CHECK(n == 3u && memcmp(sent, pps_none, 3u) == 0 && !speed);
    /* The start's take runs nothing even with a card bound: the header whole is left held, the card's answer not made. */
    for (i = 0u; i < sizeof(select_ef); i++) {
        CHECK_EQ_U(urdos_t0_take_offer(&t0, select_ef[i], sent, sizeof(sent), &speed), 0u);
    }
    CHECK(urdos_t0_held(&t0) && !t0.done);
    CHECK_EQ_U(urdos_t0_resume(&t0, sent, sizeof(sent), &speed), 1u);
    CHECK_EQ_U(sent[0], 0xA4u);
    /* The card's own ATR (urdos_t0_atr_first) carries no offer. */
    (void)urdos_t0_atr_first(&t0, &card, false, atr, sizeof(atr));
    CHECK(t0.offer == NULL && t0.card == &card);
    /* The start's take has no offer to answer a PPS from after the card's own ATR: it answers none. */
    n = 0u;
    for (i = 0u; i < sizeof(pps_512_16); i++) {
        n += urdos_t0_take_offer(&t0, pps_512_16[i], sent, sizeof(sent), &speed);
    }
    CHECK(n == 0u && !speed && urdos_t0_etu_clocks(&t0) == 372u);
    fresh();
}

void test_iso_t0(void)
{
    test_offer_hold_resume();
    test_atr_before_start();
    test_activation_and_pps();
    test_commands();
    test_direction_agrees();
}
