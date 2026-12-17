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
 * UrdOS: the sequence numbers of authentication. 3GPP TS 33.102 v19.1 Annex C.2 with the
 * parameters a profile gives (TCA v3.4.1 clause 8.4.2): SQN is SEQ, 43 bits, followed by IND,
 * 5 bits; the card keeps the SEQ it accepted last for each of the 32 index values.
 */
#ifndef URDOS_SQN_H
#define URDOS_SQN_H

#include <stdbool.h>
#include <stdint.h>

#define URDOS_SQN_LEN 6u
#define URDOS_SQN_ENTRIES 32u
#define URDOS_SQN_ARRAY (URDOS_SQN_ENTRIES * URDOS_SQN_LEN)
/* "maximum for any values within sqnInit is '07FFFFFFFFFF'H": the 43 bits of SEQ. */
#define URDOS_SEQ_MAX 0x07FFFFFFFFFFull
#define URDOS_SQN_IND_BITS 5u

/* sqnOptions, one byte. A bit that is set switches its rule off; b8 to b5 are RFU. */
#define URDOS_SQN_AK_NOT_USED 0x01u
#define URDOS_SQN_WRAP_NOT_ALLOWED 0x02u
#define URDOS_SQN_DELTA_NOT_USED 0x04u
#define URDOS_SQN_AGE_LIMIT_NOT_USED 0x08u
#define URDOS_SQN_OPTIONS_RFU 0xF0u
/* The defaults of the profile element: options '02', delta and age limit '00 00 10 00 00 00'. */
#define URDOS_SQN_OPTIONS_DEFAULT 0x02u
#define URDOS_SQN_DELTA_DEFAULT 0x10000000ull

typedef struct {
    uint8_t options;
    uint64_t delta;
    uint64_t age_limit;
} urdos_sqn_rules;

typedef struct {
    bool fresh;
    /* Fresh: the entry to set and the SEQ to set it to. */
    uint8_t index;
    uint64_t seq;
    /* Not fresh: SQN_MS, the highest number accepted so far with its index, for the re-synchronisation. */
    uint8_t highest[URDOS_SQN_LEN];
} urdos_sqn_verdict;

/* No RFU bit, and delta and age limit within 43 bits. */
bool urdos_sqn_rules_valid(const urdos_sqn_rules *rules);

/* One entry of the array: a SEQ, most significant byte first. */
uint64_t urdos_seq_read(const uint8_t entry[URDOS_SQN_LEN]);
void urdos_seq_write(uint8_t entry[URDOS_SQN_LEN], uint64_t seq);

/*
 * Is the sequence number of a challenge fresh? `array` is the 32 entries as they are stored.
 * Nothing is written: the caller sets the entry when the challenge is accepted as a whole.
 */
void urdos_sqn_check(const uint8_t array[URDOS_SQN_ARRAY], const urdos_sqn_rules *rules, const uint8_t sqn[URDOS_SQN_LEN],
                     urdos_sqn_verdict *verdict);

#endif
