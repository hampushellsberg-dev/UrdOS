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

/* UrdOS: INCREASE. TS 102 221 v18.4 clause 11.1.8. */
#include <string.h>

#include "internal.h"

/* "Lc is restricted to 0 < Lc < 128 and the maximum record length is limited to 127 bytes." */
#define VALUE_MAX 127u
#define INS_INCREASE 0x32u

urdos_sw urdos_cmd_increase(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_file_info info;
    urdos_node ef;
    uint8_t record[VALUE_MAX];
    uint8_t sfi = 0u;
    unsigned carry = 0u;
    uint16_t i;
    urdos_sw sw;

    /* Table 11.14: '00' the current EF, '100X XXXX' an SFI; P2 is '00'. */
    if (cmd->p2 != 0u || (cmd->p1 != 0u && (cmd->p1 & 0xE0u) != 0x80u)) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->p1 != 0u) {
        sfi = cmd->p1 & 0x1Fu;
        if (sfi < URDOS_SFI_MIN || sfi > URDOS_SFI_MAX) {
            return URDOS_SW_INCORRECT_P1P2;
        }
    }
    if (cmd->data_len == 0u || cmd->data_len > VALUE_MAX) {
        return URDOS_SW_WRONG_LENGTH;
    }
    sw = urdos_target_ef(card, sfi, &ef, &info);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* "the last increased/updated record of the current cyclic EF" */
    if (info.kind != URDOS_FILE_EF_CYCLIC || info.record_length > VALUE_MAX || info.record_count == 0u) {
        return URDOS_SW_INCOMPATIBLE_FILE_STRUCTURE;
    }
    /* "can only be used on files that refer to an access rule where this INS code is indicated as part of the rule" */
    sw = urdos_access_check_ins(card, ef, INS_INCREASE);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    sw = urdos_lifecycle_for_read(&info);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (!urdos_fs_read_record(card->fs, ef, 1u, record)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    /* Both are numbers with the most significant byte first; the value is added from the right. */
    for (i = 0u; i < info.record_length || i < cmd->data_len; i++) {
        unsigned add = (i < cmd->data_len) ? cmd->data[cmd->data_len - 1u - i] : 0u;

        if (i < info.record_length) {
            unsigned sum = record[info.record_length - 1u - i] + add + carry;

            record[info.record_length - 1u - i] = (uint8_t)sum;
            carry = sum >> 8;
        } else if (add != 0u) {
            /* A value with more significant bytes than the record has. */
            carry = 1u;
        }
    }
    if (carry != 0u) {
        /* "does not perform the increase if the result would exceed the maximum value of the record" */
        return URDOS_SW_INCREASE_MAX_REACHED;
    }
    /* The result goes into the oldest record, which becomes record number 1; the record pointer is set to it. */
    if (!urdos_fs_cyclic_write(card->fs, ef, record)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    card->sel.record = 1u;
    memcpy(resp->buf, record, info.record_length);
    memcpy(&resp->buf[info.record_length], cmd->data, cmd->data_len);
    resp->len = (uint16_t)(info.record_length + cmd->data_len);
    /* TS 102 241 v18.1 clause 6.2, "For the INCREASE APDU, the number of bytes updated is the record length". */
    urdos_file_event_position(card, ef, 1u, info.record_length);
    return URDOS_SW_OK;
}
