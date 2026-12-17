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

/* UrdOS: READ BINARY and READ RECORD. TS 102 221 v18.4 clauses 11.1.3 and 11.1.5. */
#include "internal.h"
#include "admin.h"

/* Table 11.11: b3 to b1 of P2. */
#define MODE_NEXT 0x02u
#define MODE_PREVIOUS 0x03u
#define MODE_ABSOLUTE_OR_CURRENT 0x04u

urdos_sw urdos_cmd_read_binary(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_file_info info;
    urdos_node ef;
    urdos_sw sw;
    uint32_t offset;
    uint32_t remaining;
    uint32_t wanted;
    uint8_t sfi = 0u;

    /* Table 11.10: b8 of P1 clear, a 15-bit offset; b8 set with b7 b6 clear, an SFI and an 8-bit offset. */
    if ((cmd->p1 & 0x80u) != 0u) {
        sfi = cmd->p1 & 0x1Fu;
        if ((cmd->p1 & 0x60u) != 0u || sfi < URDOS_SFI_MIN || sfi > URDOS_SFI_MAX) {
            return URDOS_SW_INCORRECT_P1P2;
        }
        offset = cmd->p2;
    } else {
        offset = ((uint32_t)cmd->p1 << 8) | cmd->p2;
    }
    sw = urdos_target_ef(card, sfi, &ef, &info);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (info.kind != URDOS_FILE_EF_TRANSPARENT) {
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
    if (offset >= info.size) {
        /* Table 10.11: the offset is outside the file. */
        return URDOS_SW_WRONG_P1P2;
    }
    /*
     * Le bytes are asked for; '00' asks for 256 (clause 10.1.6). What the file has from the offset
     * on is returned, and the response stage answers '6C xx' when that is less than Le
     * (clause 7.3.1.1.5.1, rule 1).
     */
    remaining = info.size - offset;
    wanted = (cmd->p3 == 0u) ? 256u : cmd->p3;
    if (wanted > remaining) {
        wanted = remaining;
    }
    if (!urdos_fs_read(card->fs, ef, offset, resp->buf, wanted)) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    /* EF UMPC on a card with LSIs claims no suspension (core/src/files.c). */
    urdos_umpc_presented(card, ef, offset, resp->buf, wanted);
    resp->len = (uint16_t)wanted;
    return URDOS_SW_OK;
}

urdos_sw urdos_cmd_read_record(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_file_info info;
    urdos_node ef;
    urdos_sw sw;
    uint8_t mode = cmd->p2 & 0x07u;
    uint8_t sfi = cmd->p2 >> 3;
    uint8_t number;
    bool sets_pointer = false;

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
    sw = urdos_access_check(card, ef, URDOS_ACCESS_READ);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    sw = urdos_lifecycle_for_read(&info);
    if (sw != URDOS_SW_OK) {
        return sw;
    }

    if (mode == MODE_ABSOLUTE_OR_CURRENT) {
        /* P1 is the record number; '00' is the current record. Neither moves the record pointer. */
        number = (cmd->p1 == 0u) ? card->sel.record : cmd->p1;
        if (number == 0u || number > info.record_count) {
            return URDOS_SW_RECORD_NOT_FOUND;
        }
    } else if (mode == MODE_NEXT) {
        if (card->sel.record == 0u) {
            number = 1u;
        } else if (card->sel.record < info.record_count) {
            number = (uint8_t)(card->sel.record + 1u);
        } else if (info.kind == URDOS_FILE_EF_CYCLIC) {
            number = 1u;
        } else {
            /* At the last record of a linear fixed EF: the pointer stays and nothing is read. */
            return URDOS_SW_RECORD_NOT_FOUND;
        }
        sets_pointer = true;
    } else {
        if (card->sel.record == 0u) {
            number = info.record_count;
        } else if (card->sel.record > 1u) {
            number = (uint8_t)(card->sel.record - 1u);
        } else if (info.kind == URDOS_FILE_EF_CYCLIC) {
            number = info.record_count;
        } else {
            return URDOS_SW_RECORD_NOT_FOUND;
        }
        sets_pointer = true;
    }

    /*
     * One complete record is read, so Le is its length. A longer Le, or '00', gets '6C xx'
     * (clause 7.3.1.1.5.1, rule 1); the command is then sent again, so the pointer must not move yet.
     */
    if (cmd->p3 == 0u || cmd->p3 > info.record_length) {
        return URDOS_SW_REPEAT_WITH_LE(info.record_length);
    }
    if (!urdos_fs_read_record(card->fs, ef, number, resp->buf)) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    resp->len = info.record_length;
    if (sets_pointer) {
        card->sel.record = number;
    }
    return URDOS_SW_OK;
}
