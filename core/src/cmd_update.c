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

/* UrdOS: UPDATE BINARY and UPDATE RECORD. TS 102 221 v18.4 clauses 11.1.4 and 11.1.6. */
#include "internal.h"

/* Table 11.11: b3 to b1 of P2. */
#define MODE_NEXT 0x02u
#define MODE_PREVIOUS 0x03u
#define MODE_ABSOLUTE_OR_CURRENT 0x04u

urdos_sw urdos_cmd_update_binary(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_file_info info;
    urdos_node ef;
    urdos_sw sw;
    uint32_t offset;
    uint8_t sfi = 0u;

    (void)resp;
    /* P1 and P2 are coded as for READ BINARY (Table 11.10). */
    if ((cmd->p1 & 0x80u) != 0u) {
        sfi = cmd->p1 & 0x1Fu;
        if ((cmd->p1 & 0x60u) != 0u || sfi < URDOS_SFI_MIN || sfi > URDOS_SFI_MAX) {
            return URDOS_SW_INCORRECT_P1P2;
        }
        offset = cmd->p2;
    } else {
        offset = ((uint32_t)cmd->p1 << 8) | cmd->p2;
    }
    if (cmd->data_len == 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    sw = urdos_target_ef(card, sfi, &ef, &info);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (info.kind != URDOS_FILE_EF_TRANSPARENT) {
        return URDOS_SW_INCOMPATIBLE_FILE_STRUCTURE;
    }
    /* "This function shall only be performed if the UPDATE access condition for this EF is satisfied." */
    sw = urdos_access_check(card, ef, URDOS_ACCESS_UPDATE);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    sw = urdos_lifecycle_for_read(&info);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (offset >= info.size) {
        return URDOS_SW_WRONG_P1P2;
    }
    if (cmd->data_len > info.size - offset) {
        /* The string does not fit between the offset and the end of the file. */
        return URDOS_SW_WRONG_LENGTH;
    }
    if (!urdos_fs_write(card->fs, ef, offset, cmd->data, cmd->data_len)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    /* TS 102 241 v18.1 clause 6.2's File Update Information, "In case of transparent file, Position = Offset". */
    urdos_file_event_position(card, ef, (uint16_t)offset, cmd->data_len);
    return URDOS_SW_OK;
}

urdos_sw urdos_cmd_update_record(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_file_info info;
    urdos_node ef;
    urdos_sw sw;
    uint8_t mode = cmd->p2 & 0x07u;
    uint8_t sfi = cmd->p2 >> 3;
    uint8_t number;
    bool sets_pointer = false;

    (void)resp;
    if (mode != MODE_NEXT && mode != MODE_PREVIOUS && mode != MODE_ABSOLUTE_OR_CURRENT) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (sfi > URDOS_SFI_MAX) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (mode != MODE_ABSOLUTE_OR_CURRENT && cmd->p1 != 0u) {
        /* "For the modes next and previous P1 has no significance and shall be set to '00'." */
        return URDOS_SW_INCORRECT_P1P2;
    }
    sw = urdos_target_ef(card, sfi, &ef, &info);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (info.kind != URDOS_FILE_EF_LINEAR_FIXED && info.kind != URDOS_FILE_EF_CYCLIC) {
        return URDOS_SW_INCOMPATIBLE_FILE_STRUCTURE;
    }
    if (info.kind == URDOS_FILE_EF_CYCLIC && mode != MODE_PREVIOUS) {
        /* "Four modes are defined of which only PREVIOUS is allowed for cyclic files." */
        return URDOS_SW_INCOMPATIBLE_FILE_STRUCTURE;
    }
    sw = urdos_access_check(card, ef, URDOS_ACCESS_UPDATE);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    sw = urdos_lifecycle_for_read(&info);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* One complete record is updated. */
    if (cmd->data_len != info.record_length) {
        return URDOS_SW_WRONG_LENGTH;
    }

    if (info.kind == URDOS_FILE_EF_CYCLIC) {
        /* The oldest record takes the data, becomes record number 1, and the pointer is set to it. */
        if (!urdos_fs_cyclic_write(card->fs, ef, cmd->data)) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        card->sel.record = 1u;
        /* "In case of record file, Position = Absolute Record number" (TS 102 241 v18.1 clause 6.2): record 1. */
        urdos_file_event_position(card, ef, 1u, info.record_length);
        return URDOS_SW_OK;
    }
    if (mode == MODE_ABSOLUTE_OR_CURRENT) {
        number = (cmd->p1 == 0u) ? card->sel.record : cmd->p1;
        if (number == 0u || number > info.record_count) {
            return URDOS_SW_RECORD_NOT_FOUND;
        }
    } else if (mode == MODE_NEXT) {
        if (card->sel.record == 0u) {
            number = 1u;
        } else if (card->sel.record < info.record_count) {
            number = (uint8_t)(card->sel.record + 1u);
        } else {
            /* At the last record: the pointer stays and no record is updated. */
            return URDOS_SW_RECORD_NOT_FOUND;
        }
        sets_pointer = true;
    } else {
        if (card->sel.record == 0u) {
            number = info.record_count;
        } else if (card->sel.record > 1u) {
            number = (uint8_t)(card->sel.record - 1u);
        } else {
            return URDOS_SW_RECORD_NOT_FOUND;
        }
        sets_pointer = true;
    }
    if (!urdos_fs_write_record(card->fs, ef, number, cmd->data)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    if (sets_pointer) {
        card->sel.record = number;
    }
    urdos_file_event_position(card, ef, number, info.record_length);
    return URDOS_SW_OK;
}
