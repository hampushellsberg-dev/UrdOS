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

/* UrdOS: verification of sequence numbers. 3GPP TS 33.102 v19.1 Annex C.2; TCA v3.4.1 clause 8.4.2. */
#include "urdos/sqn.h"

bool urdos_sqn_rules_valid(const urdos_sqn_rules *rules)
{
    return (rules->options & URDOS_SQN_OPTIONS_RFU) == 0u && rules->delta <= URDOS_SEQ_MAX && rules->age_limit <= URDOS_SEQ_MAX;
}

uint64_t urdos_seq_read(const uint8_t entry[URDOS_SQN_LEN])
{
    uint64_t value = 0u;
    unsigned i;

    for (i = 0u; i < URDOS_SQN_LEN; i++) {
        value = (value << 8) | entry[i];
    }
    return value;
}

void urdos_seq_write(uint8_t entry[URDOS_SQN_LEN], uint64_t seq)
{
    unsigned i;

    for (i = 0u; i < URDOS_SQN_LEN; i++) {
        entry[URDOS_SQN_LEN - 1u - i] = (uint8_t)(seq >> (8u * i));
    }
}

void urdos_sqn_check(const uint8_t array[URDOS_SQN_ARRAY], const urdos_sqn_rules *rules, const uint8_t sqn[URDOS_SQN_LEN],
                     urdos_sqn_verdict *verdict)
{
    uint64_t received = urdos_seq_read(sqn);
    uint64_t seq = received >> URDOS_SQN_IND_BITS;
    uint8_t index = (uint8_t)(received & (URDOS_SQN_ENTRIES - 1u));
    uint64_t entry = urdos_seq_read(&array[(unsigned)index * URDOS_SQN_LEN]);
    uint64_t highest = 0u;
    uint8_t highest_index = 0u;
    unsigned i;

    /*
     * SQN_MS = SEQ_MS || IND_MS, "the highest sequence number in the array": a sequence number is
     * SEQ followed by its index, so among entries with the same SEQ the last one holds the highest.
     */
    for (i = 0u; i < URDOS_SQN_ENTRIES; i++) {
        uint64_t value = urdos_seq_read(&array[i * URDOS_SQN_LEN]);

        if (value >= highest) {
            highest = value;
            highest_index = (uint8_t)i;
        }
    }
    urdos_seq_write(verdict->highest, (highest << URDOS_SQN_IND_BITS) | highest_index);
    verdict->index = index;
    verdict->seq = seq;

    if ((rules->options & URDOS_SQN_WRAP_NOT_ALLOWED) == 0u && entry == URDOS_SEQ_MAX) {
        /*
         * Wrap around allowed: "SQN verification shall be disabled if the respective SEQ value
         * has reached the maximum value". Before the other rules, which would hold the old
         * maximum against the number that follows it.
         */
        verdict->fresh = true;
    } else if ((rules->options & URDOS_SQN_DELTA_NOT_USED) == 0u && seq > highest && seq - highest > rules->delta) {
        /* Annex C.2.1: accepted only "if SEQ - SEQMS <= delta". */
        verdict->fresh = false;
    } else if ((rules->options & URDOS_SQN_AGE_LIMIT_NOT_USED) == 0u && highest >= seq && highest - seq >= rules->age_limit) {
        /*
         * Annex C.2.2: with a limit L, accepted only "if SEQMS - SEQ < L". A SEQ equal to SEQMS is 0 behind it, which a
         * limit of 0 does not take (sqnAgeLimit '000000000000', TCA v3.4.1 clause 8.4.2) and any other limit does.
         */
        verdict->fresh = false;
    } else {
        /* Annex C.2.2 (a) and (b): fresh when SEQ > SEQMS(i). */
        verdict->fresh = seq > entry;
    }
}
