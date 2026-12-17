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

/* UrdOS: return of response data under '61 xx' and '6C xx'. TS 102 221 v18.4 clause 7.3.1.1.5. */
#include <string.h>

#include "internal.h"
#include "urdos/wipe.h"

void urdos_pending_clear(urdos_card *card)
{
    /* What waited for GET RESPONSE, an AUTHENTICATE's keys among it: overwritten, not only forgotten. */
    urdos_wipe(card->pending, card->pending_len);
    card->pending_len = 0u;
    card->pending_off = 0u;
    card->pending_sw = URDOS_SW_OK;
    card->pending_retrieve = false;
    card->pending_more = NULL;
    card->pending_more_len = 0u;
    card->pending_again = NULL;
    card->pending_again_total = 0u;
    card->pending_again_next = 0u;
    card->pending_rmac = false;
}

/* What GET RESPONSE delivered of a first block of RETRIEVE DATA counts as sent (urdos_card.pending_retrieve). */
static void delivered(urdos_card *card, uint16_t len)
{
    if (card->pending_retrieve && card->channel == card->pending_channel && card->sel.tag.mode == URDOS_TAG_RETRIEVE) {
        card->sel.tag.done += len;
        card->sel.tag.previous_len = (uint16_t)(card->sel.tag.previous_len + len);
    }
}

void urdos_pending_more(urdos_card *card, const uint8_t *data, uint16_t len)
{
    card->pending_more = (len > 0u) ? data : NULL;
    card->pending_more_len = (data != NULL) ? len : 0u;
}

void urdos_pending_again(urdos_card *card, bool (*again)(urdos_card *card, uint32_t from, uint8_t *out, uint16_t len), uint32_t total,
                         uint32_t from)
{
    card->pending_again = (from < total) ? again : NULL;
    card->pending_again_total = total;
    card->pending_again_next = from;
}

void urdos_pending_set(urdos_card *card, const uint8_t *data, uint16_t len, urdos_sw sw)
{
    if (len > URDOS_RESPONSE_MAX) {
        len = URDOS_RESPONSE_MAX;
    }
    if (data != card->pending) {
        memmove(card->pending, data, len);
    }
    /* A shorter answer leaves nothing of a longer one before it behind its end. */
    if (card->pending_len > len) {
        urdos_wipe(&card->pending[len], (size_t)(card->pending_len - len));
    }
    card->pending_len = len;
    card->pending_off = 0u;
    card->pending_sw = sw;
    card->pending_channel = card->channel;
    card->pending_rmac = false;
}

static size_t put_sw(uint8_t *out, size_t at, urdos_sw sw)
{
    out[at] = (uint8_t)(sw >> 8);
    out[at + 1u] = (uint8_t)(sw & 0xFFu);
    return at + 2u;
}

size_t urdos_pending_deliver(urdos_card *card, uint8_t p3, uint8_t *out)
{
    uint16_t available = (uint16_t)(card->pending_len - card->pending_off);
    /* Clause 10.1.6: Le = '00' asks for the maximum, 256. */
    uint16_t le = (p3 == 0u) ? 256u : p3;
    urdos_sw sw;

    if (le > available) {
        /* Clause 7.3.1.1.5.1 rule 1: resend the header with P3 = Luicc. The data stays. */
        return put_sw(out, 0u, URDOS_SW_REPEAT_WITH_LE(available));
    }
    memcpy(out, &card->pending[card->pending_off], le);
    delivered(card, le);
    if (le == available && card->pending_more_len > 0u) {
        /*
         * The response goes on behind what was pending: the next piece takes its place, and '61 XX' says how much of it
         * waits ('61 00' for 256), as after any piece that was not the last (ISO/IEC 7816-4 chaining, which SGP.22
         * v2.7 clause 5.7.2 names for a response over 256 octets).
         */
        const uint8_t *more = card->pending_more;
        uint16_t more_len = card->pending_more_len;
        uint16_t next = (more_len > URDOS_RESPONSE_MAX) ? (uint16_t)URDOS_RESPONSE_MAX : more_len;
        urdos_sw kept = card->pending_sw;

        urdos_pending_set(card, more, next, kept);
        card->pending_more = &more[next];
        card->pending_more_len = (uint16_t)(more_len - next);
        return put_sw(out, le, URDOS_SW_RESPONSE_LENGTH(next));
    }
    if (le == available && card->pending_again != NULL) {
        /* The same, for a response its owner makes again a piece at a time: the piece is made now, into `pending`. */
        uint32_t left = card->pending_again_total - card->pending_again_next;
        uint16_t next = (left > URDOS_RESPONSE_MAX) ? (uint16_t)URDOS_RESPONSE_MAX : (uint16_t)left;
        urdos_sw kept = card->pending_sw;
        bool (*again)(urdos_card *, uint32_t, uint8_t *, uint16_t) = card->pending_again;
        uint32_t from = card->pending_again_next;
        uint32_t total = card->pending_again_total;

        if (!again(card, from, card->pending, next)) {
            /*
             * The piece after this one cannot be made: '6F 00' alone, the octets of this piece taken back, for "No data
             * shall be returned with any other status" (TS 102 221 v18.4 clause 7.3.2.0; clause 7.3.1.1.5.1 rule 2 c).
             */
            urdos_pending_clear(card);
            urdos_wipe(out, le);
            return put_sw(out, 0u, URDOS_SW_TECHNICAL_PROBLEM);
        }
        urdos_pending_set(card, card->pending, next, kept);
        urdos_pending_again(card, again, total, from + next);
        return put_sw(out, le, URDOS_SW_RESPONSE_LENGTH(next));
    }
    if (le == available) {
        /*
         * Rule 2: all data, then the status of the command it belongs to, in its form for a proactive
         * command that waits (TS 102 221 v18.4 clause 7.4.2.1: data, then '91 XX').
         */
        sw = card->pending_rmac ? card->pending_sw : urdos_proactive_status(card, card->pending_index, card->pending_sw);
        urdos_pending_clear(card);
        return put_sw(out, le, sw);
    }
    /*
     * Rule 3: Le bytes, then '61 xx' for what is left. The rest is fetched with
     * GET RESPONSE, whose final status is its own (clause 7.3.1.1.0).
     */
    card->pending_off = (uint16_t)(card->pending_off + le);
    card->pending_sw = URDOS_SW_OK;
    return put_sw(out, le, URDOS_SW_RESPONSE_LENGTH(available - le));
}
