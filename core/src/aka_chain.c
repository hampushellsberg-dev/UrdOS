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
 * UrdOS: the authentication contexts of AUTHENTICATE and the odd instruction's chaining (urdos/aka.h).
 * TS 31.102 v19.5 clause 7.1.2 (Tables 7.1.2-1 and 7.1.2-2), TS 31.103 v19 clause 7.1.2, TS 102 221 v18.4 clause
 * 11.1.16 and Table 11.18a.
 */
#include <string.h>

#include "urdos/aka.h"

const urdos_auth_context_row urdos_auth_context_rows[URDOS_AUTH_CONTEXT_COUNT] = {
#define URDOS_AUTH_CONTEXT_ROW(app, odd, code, name, function) { URDOS_AUTH_IS_ISIM_##app, (odd), (code), (function) },
    URDOS_AUTH_CONTEXT_TABLE(URDOS_AUTH_CONTEXT_ROW)
#undef URDOS_AUTH_CONTEXT_ROW
};

urdos_auth_context urdos_auth_context_of(bool isim, bool odd, uint8_t p2)
{
    unsigned i;

    /* "'1-------' Specific reference data", and for both instructions b7 to b4 '0000' (TS 31.103 v19 clause 7.1.2). */
    if ((p2 & 0xF8u) != 0x80u) {
        return URDOS_AUTH_CONTEXT_COUNT;
    }
    for (i = 0u; i < (unsigned)URDOS_AUTH_CONTEXT_COUNT; i++) {
        const urdos_auth_context_row *row = &urdos_auth_context_rows[i];

        if (row->isim == isim && row->odd == odd && row->code == (p2 & 0x07u)) {
            return (urdos_auth_context)i;
        }
    }
    return URDOS_AUTH_CONTEXT_COUNT;
}

void urdos_auth_chain_clear(urdos_auth_chain *chain)
{
    urdos_wipe(chain, sizeof(*chain));
    chain->state = URDOS_AUTH_CHAIN_IDLE;
    chain->adf = URDOS_NODE_NONE;
}

static bool same_chain(const urdos_auth_chain *chain, uint8_t channel, urdos_node adf, uint8_t p2)
{
    return chain->channel == channel && chain->adf == adf && chain->p2 == p2;
}

/*
 * The object's head: its tag, then a length of ISO/IEC 8825-1 in one octet, or '81' to '84' and one to four octets
 * (TS 31.102 v19.5 clause 7.1.2.5: "A <= 4"). HEAD_MORE while its octets are not all in, HEAD_BAD for a head this card
 * takes no object by (another tag, '80' or above '84', a length beyond the chain's buffer); else the head's octets, and
 * the object's whole length in *total.
 */
#define HEAD_MORE 0
#define HEAD_BAD (-1)
static int head_of(const uint8_t *at, uint16_t have, uint8_t tag, uint32_t *total)
{
    uint32_t value = 0u;
    uint16_t octets;
    uint16_t i;

    if (have == 0u) {
        return HEAD_MORE;
    }
    if (at[0] != tag) {
        return HEAD_BAD;
    }
    if (have < 2u) {
        return HEAD_MORE;
    }
    if (at[1] < 0x80u) {
        *total = 2u + (uint32_t)at[1];
        return 2;
    }
    octets = (uint16_t)(at[1] & 0x7Fu);
    if (octets == 0u || octets > 4u) {
        return HEAD_BAD;
    }
    if (have < 2u + octets) {
        return HEAD_MORE;
    }
    for (i = 0u; i < octets; i++) {
        value = (value << 8) | at[2u + i];
    }
    if (value > URDOS_AUTH_CHAIN_MAX) {
        return HEAD_BAD;
    }
    *total = 2u + octets + value;
    return (int)(2u + octets);
}

urdos_auth_chain_take_result urdos_auth_chain_take(urdos_auth_chain *chain, uint8_t block, uint8_t channel, urdos_node adf, uint8_t p2, uint8_t tag,
                                                   const uint8_t *data, uint16_t len)
{
    uint32_t total = 0u;
    uint16_t from;
    int head;

    switch (block) {
    case URDOS_AUTH_FIRST_DATA:
        urdos_auth_chain_clear(chain);
        chain->channel = channel;
        chain->adf = adf;
        chain->p2 = p2;
        chain->state = URDOS_AUTH_CHAIN_TAKING;
        from = 0u;
        break;
    case URDOS_AUTH_NEXT_DATA:
        if (chain->state != URDOS_AUTH_CHAIN_TAKING || !same_chain(chain, channel, adf, p2)) {
            return URDOS_AUTH_CHAIN_REFUSED;
        }
        from = chain->len;
        break;
    case URDOS_AUTH_AGAIN_DATA:
        /* The block before, sent again: what it brought is replaced by what comes now. */
        if ((chain->state != URDOS_AUTH_CHAIN_TAKING && chain->state != URDOS_AUTH_CHAIN_TAKEN) || !same_chain(chain, channel, adf, p2)) {
            return URDOS_AUTH_CHAIN_REFUSED;
        }
        from = chain->last;
        break;
    default:
        return URDOS_AUTH_CHAIN_REFUSED;
    }
    if (len > URDOS_AUTH_CHAIN_MAX - from) {
        urdos_auth_chain_clear(chain);
        return URDOS_AUTH_CHAIN_BAD;
    }
    memcpy(&chain->buf[from], data, len);
    chain->last = from;
    chain->len = (uint16_t)(from + len);
    chain->state = URDOS_AUTH_CHAIN_TAKING;
    /* The head is read as soon as its octets are in. */
    head = head_of(chain->buf, chain->len, tag, &total);
    if (head == HEAD_MORE) {
        return URDOS_AUTH_CHAIN_MORE;
    }
    if (head == HEAD_BAD || total > URDOS_AUTH_CHAIN_MAX || chain->len > total) {
        urdos_auth_chain_clear(chain);
        return URDOS_AUTH_CHAIN_BAD;
    }
    chain->total = (uint16_t)total;
    if (chain->len < chain->total) {
        return URDOS_AUTH_CHAIN_MORE;
    }
    chain->state = URDOS_AUTH_CHAIN_TAKEN;
    return URDOS_AUTH_CHAIN_WHOLE;
}

bool urdos_auth_chain_value(const urdos_auth_chain *chain, const uint8_t **value, uint16_t *len)
{
    uint32_t total = 0u;
    int head;

    if (chain->state != URDOS_AUTH_CHAIN_TAKEN) {
        return false;
    }
    head = head_of(chain->buf, chain->len, chain->buf[0], &total);
    if (head <= 0 || total != chain->total) {
        return false;
    }
    *value = &chain->buf[head];
    *len = (uint16_t)(chain->total - (uint16_t)head);
    return true;
}

void urdos_auth_chain_respond(urdos_auth_chain *chain, uint16_t len)
{
    /* What is left of the request behind the response goes: it is the terminal's data, and the response may be shorter. */
    if (len < URDOS_AUTH_CHAIN_MAX) {
        urdos_wipe(&chain->buf[len], URDOS_AUTH_CHAIN_MAX - len);
    }
    chain->state = URDOS_AUTH_CHAIN_GIVING;
    chain->total = len;
    chain->len = 0u;
    chain->last = 0u;
}

urdos_auth_chain_give_result urdos_auth_chain_give(urdos_auth_chain *chain, uint8_t block, uint8_t channel, urdos_node adf, uint8_t p2,
                                                   uint16_t le, uint16_t *at, uint16_t *len)
{
    uint16_t from;
    uint16_t left;

    if (chain->state != URDOS_AUTH_CHAIN_GIVING || !same_chain(chain, channel, adf, p2) || le == 0u) {
        return URDOS_AUTH_CHAIN_GIVE_REFUSED;
    }
    switch (block) {
    case URDOS_AUTH_FIRST_RESPONSE:
        from = 0u;
        break;
    case URDOS_AUTH_NEXT_RESPONSE:
        from = chain->len;
        break;
    case URDOS_AUTH_AGAIN_RESPONSE:
        from = chain->last;
        break;
    default:
        return URDOS_AUTH_CHAIN_GIVE_REFUSED;
    }
    left = (uint16_t)(chain->total - from);
    if (left == 0u && chain->total != 0u) {
        return URDOS_AUTH_CHAIN_GIVE_REFUSED;
    }
    *at = from;
    if (le > left) {
        /* Clause 7.3.1.1.5.1: the card answers '6C xx' and the terminal asks again; nothing is given yet. */
        *len = left;
        return URDOS_AUTH_CHAIN_GIVEN_LAST;
    }
    *len = le;
    chain->last = from;
    chain->len = (uint16_t)(from + le);
    return (chain->len < chain->total) ? URDOS_AUTH_CHAIN_GIVEN_MORE : URDOS_AUTH_CHAIN_GIVEN_LAST;
}
