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

/* UrdOS tests: verification of sequence numbers, 3GPP TS 33.102 v19.1 Annex C.2 with the options of TCA v3.4.1 clause 8.4.2. */
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/sqn.h"

static uint8_t array[URDOS_SQN_ARRAY];

static void set(unsigned index, uint64_t seq)
{
    urdos_seq_write(&array[index * URDOS_SQN_LEN], seq);
}

/* The verdict on SEQ with IND under the rules; when it is fresh the entry is set, as a card does on acceptance. */
static bool offer(const urdos_sqn_rules *rules, uint64_t seq, unsigned ind, urdos_sqn_verdict *verdict)
{
    uint8_t sqn[URDOS_SQN_LEN];

    urdos_seq_write(sqn, (seq << URDOS_SQN_IND_BITS) | ind);
    urdos_sqn_check(array, rules, sqn, verdict);
    CHECK_EQ_U(verdict->index, ind);
    CHECK(verdict->seq == seq);
    if (verdict->fresh) {
        set(ind, seq);
    }
    return verdict->fresh;
}

static bool highest_is(const urdos_sqn_verdict *verdict, uint64_t seq, unsigned ind)
{
    return urdos_seq_read(verdict->highest) == ((seq << URDOS_SQN_IND_BITS) | ind);
}

void test_sqn(void)
{
    /* The profile's defaults: the anonymity key used, no wrap around, delta and age limit of 2^28. */
    urdos_sqn_rules rules = { URDOS_SQN_OPTIONS_DEFAULT, URDOS_SQN_DELTA_DEFAULT, URDOS_SQN_DELTA_DEFAULT };
    urdos_sqn_rules other;
    urdos_sqn_verdict v;
    uint8_t entry[URDOS_SQN_LEN];
    unsigned i;

    /* An entry is 43 bits of SEQ in six bytes, and a number splits into SEQ and five bits of IND. */
    urdos_seq_write(entry, URDOS_SEQ_MAX);
    CHECK(memcmp(entry, "\x07\xFF\xFF\xFF\xFF\xFF", 6) == 0);
    CHECK(urdos_seq_read(entry) == URDOS_SEQ_MAX);
    urdos_seq_write(entry, 0x0102030405ull);
    CHECK(memcmp(entry, "\x00\x01\x02\x03\x04\x05", 6) == 0);
    CHECK_EQ_U(URDOS_SQN_ENTRIES, 1u << URDOS_SQN_IND_BITS);

    /* Annex C.2.2: every entry starts at zero, and a number is fresh when its SEQ is above the entry of its index. */
    memset(array, 0, sizeof(array));
    CHECK(!offer(&rules, 0u, 0u, &v));
    CHECK(highest_is(&v, 0u, 31u));             /* every entry holds SEQ 0: the highest SEQ || IND is the last one's */
    CHECK(offer(&rules, 1u, 0u, &v));
    CHECK(!offer(&rules, 1u, 0u, &v));          /* (b): the same number again */
    CHECK(highest_is(&v, 1u, 0u));
    CHECK(offer(&rules, 1u, 7u, &v));           /* the same SEQ under another index is another entry */
    CHECK(offer(&rules, 5u, 3u, &v));
    CHECK(offer(&rules, 2u, 0u, &v));           /* below the highest, above its own entry */
    CHECK(!offer(&rules, 2u, 0u, &v));
    CHECK(highest_is(&v, 5u, 3u));              /* SQN_MS is the highest of the array, with the index it came under */
    CHECK(!offer(&rules, 4u, 3u, &v));
    CHECK(offer(&rules, 6u, 31u, &v));
    CHECK(!offer(&rules, 0u, 9u, &v));          /* SEQ 0 is above no entry */
    CHECK(highest_is(&v, 6u, 31u));
    /*
     * Entries with the same SEQ: "the highest sequence number in the array" is SEQ with the
     * highest of their index values, whichever was accepted last.
     */
    CHECK(offer(&rules, 6u, 30u, &v));
    CHECK(!offer(&rules, 6u, 30u, &v));
    CHECK(highest_is(&v, 6u, 31u));
    CHECK(offer(&rules, 6u, 12u, &v));
    CHECK(!offer(&rules, 6u, 12u, &v));
    CHECK(highest_is(&v, 6u, 31u));
    CHECK(offer(&rules, 7u, 12u, &v));
    CHECK(!offer(&rules, 7u, 12u, &v));
    CHECK(highest_is(&v, 7u, 12u));
    CHECK(offer(&rules, 7u, 2u, &v));
    CHECK(!offer(&rules, 0u, 0u, &v));
    CHECK(highest_is(&v, 7u, 12u));
    for (i = 0; i < URDOS_SQN_ENTRIES; i++) {
        CHECK(urdos_seq_read(&array[i * URDOS_SQN_LEN]) <= 7u);
    }

    /* Annex C.2.1: a jump of more than delta above SEQ_MS is not accepted; delta itself is. */
    memset(array, 0, sizeof(array));
    set(4u, 1000u);
    CHECK(!offer(&rules, 1000u + URDOS_SQN_DELTA_DEFAULT + 1u, 4u, &v));
    CHECK(highest_is(&v, 1000u, 4u));
    CHECK(!offer(&rules, 1000u + URDOS_SQN_DELTA_DEFAULT + 1u, 5u, &v));   /* whatever the index: it is against SEQ_MS */
    CHECK(offer(&rules, 1000u + URDOS_SQN_DELTA_DEFAULT, 5u, &v));
    other = rules;
    other.options |= URDOS_SQN_DELTA_NOT_USED;
    CHECK(offer(&other, URDOS_SEQ_MAX, 6u, &v));  /* the rule switched off: any jump */

    /* Annex C.2.2: with a limit L a number is accepted only while SEQ_MS - SEQ < L. */
    memset(array, 0, sizeof(array));
    other = rules;
    other.age_limit = 100u;
    set(0u, 5000u);
    CHECK(offer(&other, 4901u, 1u, &v));        /* 99 behind */
    CHECK(!offer(&other, 4900u, 2u, &v));       /* 100 behind */
    CHECK(highest_is(&v, 5000u, 0u));
    CHECK(!offer(&other, 1u, 3u, &v));
    other.options |= URDOS_SQN_AGE_LIMIT_NOT_USED;
    CHECK(offer(&other, 1u, 3u, &v));           /* the rule switched off: as old as it likes, if above its entry */
    CHECK(!offer(&other, 1u, 3u, &v));
    /*
     * A limit of zero: "SEQMS - SEQ < 0" holds only above SEQ_MS, so nothing behind it and not SEQ_MS itself, even under
     * an index whose entry is lower (gap item 244 (4) (d)); a limit of one takes SEQ_MS under such an index.
     */
    other = rules;
    other.age_limit = 0u;
    CHECK(!offer(&other, 4999u, 4u, &v));
    CHECK(!offer(&other, 5000u, 4u, &v));
    CHECK(highest_is(&v, 5000u, 0u));
    CHECK(urdos_seq_read(&array[4u * URDOS_SQN_LEN]) == 0u);
    CHECK(offer(&other, 5001u, 4u, &v));
    other.age_limit = 1u;
    CHECK(!offer(&other, 5000u, 5u, &v));       /* 1 behind SEQ_MS 5001 */
    CHECK(offer(&other, 5001u, 5u, &v));        /* SEQ_MS itself, its entry lower */

    /* The wrap around. Not allowed (the default): an entry at the maximum takes nothing more. */
    memset(array, 0, sizeof(array));
    set(2u, URDOS_SEQ_MAX);
    CHECK(!offer(&rules, 1u, 2u, &v));
    CHECK(!offer(&rules, URDOS_SEQ_MAX, 2u, &v));
    CHECK(highest_is(&v, URDOS_SEQ_MAX, 2u));
    CHECK(memcmp(v.highest, "\xFF\xFF\xFF\xFF\xFF\xE2", 6) == 0);
    /* Allowed: verification is off for that entry, age limit and all, and the entry takes the new number. */
    other = rules;
    other.options &= (uint8_t)~URDOS_SQN_WRAP_NOT_ALLOWED;
    CHECK(offer(&other, 1u, 2u, &v));
    CHECK(urdos_seq_read(&array[2u * URDOS_SQN_LEN]) == 1u);
    CHECK(!offer(&other, 1u, 2u, &v));          /* and from there on it is verified again */
    /* Only the entry that reached the maximum: another index is held to the rules. */
    memset(array, 0, sizeof(array));
    set(2u, URDOS_SEQ_MAX);
    CHECK(!offer(&other, 1u, 3u, &v));          /* too old against SEQ_MS */
    CHECK(offer(&other, URDOS_SEQ_MAX, 3u, &v));
    CHECK(offer(&other, 7u, 3u, &v));           /* that entry is at the maximum now too */

    /* Which rules a profile may bring. */
    CHECK(urdos_sqn_rules_valid(&rules));
    other = rules;
    other.options = 0x0Fu;
    CHECK(urdos_sqn_rules_valid(&other));
    other.options = 0x10u;
    CHECK(!urdos_sqn_rules_valid(&other));
    other.options = 0x82u;
    CHECK(!urdos_sqn_rules_valid(&other));
    other = rules;
    other.delta = URDOS_SEQ_MAX;
    other.age_limit = URDOS_SEQ_MAX;
    CHECK(urdos_sqn_rules_valid(&other));
    other.delta = URDOS_SEQ_MAX + 1u;
    CHECK(!urdos_sqn_rules_valid(&other));
    other.delta = 0u;
    other.age_limit = URDOS_SEQ_MAX + 1u;
    CHECK(!urdos_sqn_rules_valid(&other));
}
