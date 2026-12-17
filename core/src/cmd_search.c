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
 * UrdOS: SEARCH RECORD. TS 102 221 v18.4 clause 11.1.7.
 *
 * A record matches when it contains the search string at or after the place the search starts:
 * its first byte, a given offset, or the byte after the first occurrence of a given value.
 * That is what TS 102 230-2 v17.5 clause 6.9.1.7 expects of a card in every step but one.
 */
#include <string.h>

#include "internal.h"

/* Table 11.12: b3 to b1 of P2. */
#define MODE_SIMPLE_FORWARD 0x04u
#define MODE_SIMPLE_BACKWARD 0x05u
#define MODE_ENHANCED 0x06u
#define MODE_PROPRIETARY 0x07u

/* Table 11.13: the first byte of the search indication. */
#define IND_FROM_VALUE 0x08u
#define IND_START_MASK 0x07u
#define IND_FORWARD_FROM_P1 0x04u
#define IND_BACKWARD_FROM_P1 0x05u
#define IND_FORWARD_FROM_NEXT 0x06u
#define IND_BACKWARD_FROM_PREVIOUS 0x07u

static bool contains(const uint8_t *record, uint16_t record_len, uint16_t from, const uint8_t *pattern, uint16_t pattern_len)
{
    uint16_t at;

    if (from > record_len || pattern_len > (uint16_t)(record_len - from)) {
        return false;
    }
    for (at = from; (uint16_t)(at + pattern_len) <= record_len; at++) {
        if (memcmp(&record[at], pattern, pattern_len) == 0) {
            return true;
        }
    }
    return false;
}

urdos_sw urdos_cmd_search_record(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_file_info info;
    urdos_node ef;
    urdos_sw sw;
    uint8_t record[URDOS_RECORD_LENGTH_MAX];
    uint8_t mode = cmd->p2 & 0x07u;
    uint8_t sfi = cmd->p2 >> 3;
    const uint8_t *pattern = cmd->data;
    uint16_t pattern_len = cmd->data_len;
    bool forward = true;
    bool from_value = false;
    bool relative = false; /* the search starts beside the current record, not at a numbered one */
    uint8_t start_byte = 0u;
    uint16_t number;
    uint16_t first_found = 0u;
    int step;

    if (mode < MODE_SIMPLE_FORWARD) {
        /* Table 11.12: these values are reserved. */
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (mode == MODE_PROPRIETARY) {
        return URDOS_SW_FUNCTION_NOT_SUPPORTED;
    }
    if (sfi > URDOS_SFI_MAX) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (pattern_len == 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (mode == MODE_SIMPLE_BACKWARD) {
        forward = false;
    } else if (mode == MODE_ENHANCED) {
        /* Two bytes of search indication, then the search string. */
        if (pattern_len < 3u || (cmd->data[0] & 0xF0u) != 0u || (cmd->data[0] & IND_START_MASK) < IND_FORWARD_FROM_P1) {
            return URDOS_SW_INCORRECT_DATA;
        }
        from_value = (cmd->data[0] & IND_FROM_VALUE) != 0u;
        start_byte = cmd->data[1];
        switch (cmd->data[0] & IND_START_MASK) {
        case IND_BACKWARD_FROM_P1:
            forward = false;
            break;
        case IND_FORWARD_FROM_NEXT:
            relative = true;
            break;
        case IND_BACKWARD_FROM_PREVIOUS:
            relative = true;
            forward = false;
            break;
        default:
            break;
        }
        if (relative && cmd->p1 != 0u) {
            /* "P1 has no significance ... and shall be set to '00'." */
            return URDOS_SW_INCORRECT_P1P2;
        }
        pattern = &cmd->data[2];
        pattern_len = (uint16_t)(pattern_len - 2u);
    }

    sw = urdos_target_ef(card, sfi, &ef, &info);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (info.kind != URDOS_FILE_EF_LINEAR_FIXED && info.kind != URDOS_FILE_EF_CYCLIC) {
        return URDOS_SW_INCOMPATIBLE_FILE_STRUCTURE;
    }
    /* "This function shall only be performed if the READ access condition for this EF is satisfied." */
    sw = urdos_access_check(card, ef, URDOS_ACCESS_READ);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    sw = urdos_lifecycle_for_read(&info);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (pattern_len > info.record_length || (!from_value && start_byte >= info.record_length)) {
        /* A string longer than a record, or an offset past its end, can name nothing in this file. */
        return URDOS_SW_INCORRECT_DATA;
    }

    /* Where the search starts. */
    if (relative) {
        if (card->sel.record == 0u) {
            number = forward ? 1u : info.record_count;
        } else {
            number = forward ? (uint16_t)(card->sel.record + 1u) : (uint16_t)(card->sel.record - 1u);
        }
    } else {
        /* P1 is a record number; '00' is the current record. */
        number = (cmd->p1 == 0u) ? card->sel.record : cmd->p1;
        if (number == 0u || number > info.record_count) {
            return URDOS_SW_RECORD_NOT_FOUND;
        }
    }

    step = forward ? 1 : -1;
    for (; number >= 1u && number <= info.record_count; number = (uint16_t)((int)number + step)) {
        uint16_t from = start_byte;

        if (!urdos_fs_read_record(card->fs, ef, (uint8_t)number, record)) {
            return URDOS_SW_EXEC_MEMORY_UNCHANGED;
        }
        if (from_value) {
            const uint8_t *hit = memchr(record, start_byte, info.record_length);

            if (hit == NULL) {
                continue;
            }
            from = (uint16_t)((hit - record) + 1);
        }
        if (contains(record, info.record_length, from, pattern, pattern_len)) {
            if (first_found == 0u) {
                first_found = number;
            }
            resp->buf[resp->len++] = (uint8_t)number;
        }
    }

    if (first_found != 0u) {
        /* "The record pointer shall be set to the first record where the search pattern was found." */
        card->sel.record = (uint8_t)first_found;
    }
    /* No match: '90 00' with no data. The clause allows that or the warning '62 82'. */
    return URDOS_SW_OK;
}
