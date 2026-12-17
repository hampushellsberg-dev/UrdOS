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

/* UrdOS: the card's side of T=0 on the contacts (urdos/iso_t0.h). */
#include "urdos/iso_t0.h"

#include <string.h>

#include "urdos/atr.h"
#include "urdos/lsi.h"

/*
 * In the Pico 2's release build (meson option pico2_release) the code each character of the contacts goes
 * through stays in RAM, in the sections the Pico SDK's linker scripts copy there (".time_critical.*", the
 * SDK's __not_in_flash_func), so that no character waits for the flash. Elsewhere the attribute is not given.
 */
#if defined(URDOS_RAM_INTERFACE) && URDOS_RAM_INTERFACE
#define T0_RAM(name) __attribute__((section(".time_critical." #name))) name
#else
#define T0_RAM(name) name
#endif

enum {
    T0_HEADER = 0, /* collecting the five bytes of a header (or, while negotiable, a PPS that starts with 'FF') */
    T0_PPS,        /* collecting the rest of a PPS request */
    T0_DATA        /* collecting the P3 data bytes after the ACK */
};

#define PPSS 0xFFu
/* PPS0: b5, b6, b7 say PPS1, PPS2, PPS3 follow; b4 to b1 the protocol (ISO/IEC 7816-3, as the CCID specification Rev 1.10
 * restates it: "FF PPS0 PPS1 PPS2 PPS3 PCK, with PPS1, PPS2, PPS3 optional"). */
#define PPS0_PPS1 0x10u
#define PPS0_PPS2 0x20u
#define PPS0_PPS3 0x40u
#define F_DEFAULT 372u
#define D_DEFAULT 1u

size_t urdos_t0_atr_first(urdos_t0 *t0, urdos_card *card, bool cold, uint8_t *atr, size_t cap)
{
    memset(t0, 0, sizeof(*t0));
    t0->card = card;
    t0->cold = cold;
    t0->starting = true;
    t0->state = T0_HEADER;
    t0->negotiable = true;
    t0->f = F_DEFAULT;
    t0->d = D_DEFAULT;
    /*
     * The ATR is the card's features, whether it has a platform and whether its MF is terminated (urdos_card_atr), nothing
     * the start changes: the file system the last start mounted stays mounted across a power-off (row A143).
     */
    return urdos_card_atr(card, atr, cap);
}

size_t urdos_t0_atr_offer(urdos_t0 *t0, const urdos_features *offer, bool cold, uint8_t *atr, size_t cap)
{
    return urdos_t0_atr_offer_with(t0, offer, 0u, cold, atr, cap);
}

size_t urdos_t0_atr_offer_with(urdos_t0 *t0, const urdos_features *offer, uint8_t interfaces, bool cold, uint8_t *atr, size_t cap)
{
    memset(t0, 0, sizeof(*t0));
    t0->cold = cold;
    t0->starting = true;
    t0->state = T0_HEADER;
    t0->negotiable = true;
    t0->f = F_DEFAULT;
    t0->d = D_DEFAULT;
    t0->offer = offer;
    /* Only what a contact layer offers: the card's state (URDOS_ATR_TERMINATED) is the card's ATR's, never the board's. */
    t0->offer_interfaces = (uint8_t)(interfaces & (URDOS_ATR_T1 | URDOS_ATR_LSI));
    return urdos_atr_build_offer(offer, t0->offer_interfaces, atr, cap);
}

void urdos_t0_bind(urdos_t0 *t0, urdos_card *card)
{
    t0->card = card;
}

bool T0_RAM(urdos_t0_held)(const urdos_t0 *t0)
{
    return t0->state == T0_HEADER && t0->apdu_len == 5u;
}

void urdos_t0_start(urdos_t0 *t0)
{
    if (t0->card == NULL) {
        return;
    }
    if (!t0->starting) {
        return;
    }
    t0->starting = false;
    /* With LSIs every LSE starts with the physical interface (TS 102 221 v18.4 clause 8.10); PPS2 says later if they are used. */
    if (t0->lsi != NULL) {
        urdos_lsi_power(t0->lsi, t0->cold, false);
    } else if (t0->cold) {
        urdos_card_power_on(t0->card);
    } else {
        urdos_card_reset(t0->card);
    }
}

size_t urdos_t0_activate(urdos_t0 *t0, urdos_card *card, bool cold, uint8_t *atr, size_t cap)
{
    size_t len = urdos_t0_atr_first(t0, card, cold, atr, cap);

    urdos_t0_start(t0);
    return len;
}

bool T0_RAM(urdos_t0_between)(const urdos_t0 *t0)
{
    return t0->state == T0_HEADER && t0->apdu_len == 0u;
}

uint32_t T0_RAM(urdos_t0_etu_clocks)(const urdos_t0 *t0)
{
    return (uint32_t)t0->f / t0->d;
}

/*
 * The first TB after T = 15 the ATR sent (TS 102 221 v18.4 Table 6.7), as
 * urdos_atr_build_offer makes it: b8 with b2 for the eUICC-related functions of a card on
 * its platform, b8 with b1 for LSIs, b8 with b4 for TS 102 484's secure channel and b3
 * beside it when the card requires the platform's (urdos_card_atr). 0: the ATR has none.
 */
static uint8_t global_tb(const urdos_card *card)
{
    uint8_t tb = 0u;

    if (card->features->euicc_functions && card->platform != NULL && !urdos_card_terminated(card)) {
        tb |= 0x82u;
    }
    if ((card->interfaces & URDOS_ATR_LSI) != 0u) {
        tb |= 0x81u;
    }
    if (card->features->secure_channel) {
        tb |= 0x88u;
        if (urdos_sc484_platform_required(card)) {
            tb |= 0x84u;
        }
    }
    return tb;
}

/*
 * D of a PPS1 the card takes, 0 for one it does not. F = 512 (Fi code '9') with D = 8, 16 or 32 (Di codes '4', '5',
 * '6'; the coding of TA1 as TS 102 230-1 v17.3 clause 6.5.4 writes '94' and '95'), up to the D the ATR's TA1 offered
 * with F = 512: '95' takes '94' and '95', '96' all three, '11' (372, 1) none. TS 102 221 v18.4 clause 6.3.2: (512, 8)
 * and (512, 16) at least, "other values may also be supported"; D = 64 is not, Table 6.6's edges being the board's.
 */
static uint8_t T0_RAM(pps1_d)(uint8_t pps1, uint8_t offered)
{
    uint8_t di = (uint8_t)(pps1 & 0x0Fu);

    if ((pps1 & 0xF0u) != 0x90u || (offered & 0xF0u) != 0x90u || di < 4u || di > 6u || di > (offered & 0x0Fu)) {
        return 0u;
    }
    return (uint8_t)(1u << (di - 1u));
}

/*
 * The PPS taken, the answer into send (TS 102 221 v18.4 clause 6.4). PPS1: the pairs of clause 6.3.2 that the card
 * offers, by the codes of TS 102 230-1 v17.3 clause 6.5.4 ('94' F=512 D=8, '95' F=512 D=16, and '96' F=512 D=32 where TA1
 * offers it, pps1_d), echoed and taken; any other left out of the answer, which keeps (372, 1). PPS2: "PPS2 shall only be used if the first tBi (i > 2) after T = 15 is
 * present in the ATR", its coding that TB's: echoed when it asks for no more than the ATR offered ('00' included, TS
 * 102 230-2 v17.5 clause 6.4.3.3 step 2), else left out with PPS1 kept; with b1 the LSIs of clause 7.5 are used in the
 * card session. PPS3 is left out. The protocol: T = 0, or T = 1 when the ATR offered it (URDOS_ATR_T1); any other has no
 * answer, nor has a PCK that does not make the XOR of all the characters zero.
 */
static size_t T0_RAM(pps_build)(urdos_t0 *t0, uint8_t *send, bool *speed, uint8_t interfaces, uint8_t offered, uint8_t tb)
{
    const uint8_t *r = t0->pps;
    uint8_t pps0 = r[1];
    bool with1 = (pps0 & PPS0_PPS1) != 0u;
    bool with2 = (pps0 & PPS0_PPS2) != 0u;
    uint8_t pps1 = with1 ? r[2] : 0u;
    uint8_t pps2 = with2 ? r[with1 ? 3u : 2u] : 0u;
    uint8_t protocol = pps0 & 0x0Fu;
    uint8_t answer0;
    size_t n = 0u;
    uint8_t check = 0u;
    bool take1;
    bool take2;
    size_t i;

    for (i = 0u; i < t0->pps_len; i++) {
        check ^= r[i];
    }
    if (check != 0u || (protocol != 0u && (protocol != 1u || (interfaces & URDOS_ATR_T1) == 0u))) {
        return 0u;
    }
    /* What the ATR offered in TA1 bounds what is taken: '96' offers three pairs, '95' two, '94' the one, '11' (372, 1) none. */
    take1 = with1 && pps1_d(pps1, offered) != 0u;
    take2 = with2 && tb != 0u && (pps2 == 0u || ((pps2 & 0x80u) != 0u && (pps2 & (uint8_t)~tb) == 0u));
    answer0 = (uint8_t)(protocol | (take1 ? PPS0_PPS1 : 0u) | (take2 ? PPS0_PPS2 : 0u));
    send[n++] = PPSS;
    send[n++] = answer0;
    if (take1) {
        send[n++] = pps1;
        t0->f = 512u;
        t0->d = pps1_d(pps1, offered);
        *speed = true;
    }
    /* The characters after this answer are T = 1's (clause 7.2.3.0: "after a successful PPS exchange"). */
    t0->protocol = protocol;
    if (take2) {
        send[n++] = pps2;
    }
    if (t0->lsi != NULL) {
        t0->lsi->used = take2 && (pps2 & 0x01u) != 0u;
    }
    check = 0u;
    for (i = 0u; i < n; i++) {
        check ^= send[i];
    }
    send[n++] = check;
    return n;
}

/* The PPS answered from what the ATR sent offered: the card's own ATR, or the one built from a board's features. */
static size_t T0_RAM(pps_answer)(urdos_t0 *t0, uint8_t *send, bool *speed)
{
    /*
     * An ATR built from a board's features offered what urdos_t0_atr_offer_with was given beside T
     * = 0 (T = 1 on a board that runs it), and its TA1 and TB as urdos_atr_build_offer has them.
     */
    uint8_t interfaces = (t0->offer != NULL) ? t0->offer_interfaces : t0->card->interfaces;
    uint8_t offered = (t0->offer != NULL) ? t0->offer->ta1 : t0->card->features->ta1;
    uint8_t tb = (t0->offer != NULL) ? urdos_atr_global_tb(t0->offer, t0->offer_interfaces) : global_tb(t0->card);

    return pps_build(t0, send, speed, interfaces, offered, tb);
}

/* The PPS of the start, from the board's features alone (no card is asked: urdos_t0_take_offer); none without them. */
static size_t T0_RAM(pps_offer)(urdos_t0 *t0, uint8_t *send, bool *speed)
{
    if (t0->offer == NULL) {
        return 0u;
    }
    return pps_build(t0, send, speed, t0->offer_interfaces, t0->offer->ta1, urdos_atr_global_tb(t0->offer, t0->offer_interfaces));
}

/* The command whole, run by the card; what goes out after it: the ACK and the data for a case 2, else the status. */
static size_t run(urdos_t0 *t0, bool le, uint8_t *send)
{
    size_t got = (t0->lsi != NULL) ? urdos_lsi_apdu(t0->lsi, URDOS_LSI_SELECTED, t0->apdu, t0->apdu_len, t0->response, sizeof(t0->response))
                                   : urdos_card_apdu(t0->card, t0->apdu, t0->apdu_len, t0->response, sizeof(t0->response));
    size_t n = 0u;

    t0->state = T0_HEADER;
    t0->done = true;
    t0->done_len = t0->apdu_len;
    t0->apdu_len = 0u;
    if (got < 2u) {
        return 0u;
    }
    /* Data goes out only where P3 is Le: after the ACK, then SW1 SW2 (clause 7.2.2.3.1). */
    if (le && got > 2u) {
        send[n++] = t0->apdu[1];
        memcpy(&send[n], t0->response, got - 2u);
        n += got - 2u;
    }
    send[n++] = t0->response[got - 2u];
    send[n++] = t0->response[got - 1u];
    return n;
}

static size_t header_whole(urdos_t0 *t0, uint8_t *send);

/* What a character taken leaves to do: nothing, a PPS to answer, or a command to run (its data whole, or its header). */
typedef enum { T0_TAKEN, T0_PPS_WHOLE, T0_READY } t0_step;

/*
 * One character, up to the point where something has to answer it. Answers and runs nothing itself, so that
 * urdos_t0_take_offer, which the start polls from inside the store's reads, cannot reach the card.
 */
static t0_step T0_RAM(take_one)(urdos_t0 *t0, uint8_t octet)
{
    t0->done = false;
    switch (t0->state) {
    case T0_PPS:
        t0->pps[t0->pps_len++] = octet;
        if (t0->pps_len == 2u) {
            /* PPS0 known: PPS1 to PPS3 as it says, then PCK. */
            t0->pps_need = (uint8_t)(3u + ((octet & PPS0_PPS1) != 0u) + ((octet & PPS0_PPS2) != 0u) + ((octet & PPS0_PPS3) != 0u));
        }
        if (t0->pps_len > 2u && t0->pps_len == t0->pps_need) {
            t0->state = T0_HEADER;
            t0->negotiable = false;
            return T0_PPS_WHOLE;
        }
        return T0_TAKEN;
    case T0_DATA:
        t0->apdu[t0->apdu_len++] = octet;
        return (t0->apdu_len >= t0->need) ? T0_READY : T0_TAKEN;
    default:
        break;
    }
    if (t0->apdu_len == 0u && t0->negotiable && octet == PPSS) {
        t0->state = T0_PPS;
        t0->pps[0] = octet;
        t0->pps_len = 1u;
        t0->pps_need = 0u;
        return T0_TAKEN;
    }
    if (urdos_t0_held(t0)) {
        /* A header held for the card; the terminal waits for a procedure byte and sends nothing more. */
        return T0_TAKEN;
    }
    t0->apdu[t0->apdu_len++] = octet;
    if (t0->apdu_len < 5u) {
        return T0_TAKEN;
    }
    t0->negotiable = false;
    return (t0->card != NULL) ? T0_READY : T0_TAKEN;
}

size_t T0_RAM(urdos_t0_take)(urdos_t0 *t0, uint8_t octet, uint8_t *send, size_t cap, bool *speed)
{
    t0_step step;

    *speed = false;
    if (cap < URDOS_T0_SEND_MAX) {
        return 0u;
    }
    step = take_one(t0, octet);
    if (step == T0_PPS_WHOLE) {
        return pps_answer(t0, send, speed);
    }
    if (step != T0_READY) {
        return 0u;
    }
    /* The data of a command whole: it runs; a header whole: its procedure byte, or it runs (clause 7.2.2.3). */
    return (t0->state == T0_DATA) ? run(t0, false, send) : header_whole(t0, send);
}

size_t T0_RAM(urdos_t0_take_offer)(urdos_t0 *t0, uint8_t octet, uint8_t *send, size_t cap, bool *speed)
{
    *speed = false;
    if (cap < URDOS_T0_SEND_MAX) {
        return 0u;
    }
    /* No card is asked during the start: a PPS from the offer alone, a header whole held (urdos_t0_held), nothing run. */
    return (take_one(t0, octet) == T0_PPS_WHOLE) ? pps_offer(t0, send, speed) : 0u;
}

size_t urdos_t0_resume(urdos_t0 *t0, uint8_t *send, size_t cap, bool *speed)
{
    *speed = false;
    t0->done = false;
    if (cap < URDOS_T0_SEND_MAX || t0->card == NULL || !urdos_t0_held(t0)) {
        return 0u;
    }
    return header_whole(t0, send);
}

/* The five octets of a header in apdu: the command run, or its ACK sent and its data bytes taken (clause 7.2.2.3). */
static size_t header_whole(urdos_t0 *t0, uint8_t *send)
{
    if ((t0->lsi != NULL) ? urdos_lsi_p3_is_le(t0->lsi, t0->apdu) : urdos_card_p3_is_le(t0->card, t0->apdu)) {
        return run(t0, true, send);
    }
    /* P3 is Lc: none to come runs the command now; else the ACK, and the data bytes are taken. */
    if (t0->apdu[4] == 0u) {
        return run(t0, false, send);
    }
    t0->state = T0_DATA;
    t0->need = (uint16_t)(5u + t0->apdu[4]);
    send[0] = t0->apdu[1];
    return 1u;
}
