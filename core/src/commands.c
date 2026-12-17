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

/* UrdOS: the instruction table and what this build implements of it. */
#include "admin.h"
#include "internal.h"

/* Table 10.5 of TS 102 221 v18.4 and Table 1 of TS 102 222 v17.1, from the one list in urdos/ins.h. */
const urdos_ins_row urdos_ins_rows[URDOS_CMD_COUNT] = {
#define URDOS_INS_ROW(name, ins, klass) [URDOS_CMD_##name] = { (ins), (uint8_t)(klass) },
    URDOS_INS_TABLE(URDOS_INS_ROW)
    URDOS_INS_TABLE_TS102222(URDOS_INS_ROW)
    URDOS_INS_TABLE_GP(URDOS_INS_ROW)
#undef URDOS_INS_ROW
};

/*
 * The implemented rows. A row without a handler is an instruction this build does not
 * support; the dispatcher answers it '6D 00' (Table 10.11) and never guesses.
 */
const urdos_cmd_impl urdos_cmd_impls[URDOS_CMD_COUNT] = {
    [URDOS_CMD_SELECT] = { urdos_cmd_select, URDOS_P3_IS_LC },
    [URDOS_CMD_STATUS] = { urdos_cmd_status, URDOS_P3_IS_LE_OR_ABSENT },
    [URDOS_CMD_READ_BINARY] = { urdos_cmd_read_binary, URDOS_P3_IS_LE },
    [URDOS_CMD_READ_RECORD] = { urdos_cmd_read_record, URDOS_P3_IS_LE },
    [URDOS_CMD_SEARCH_RECORD] = { urdos_cmd_search_record, URDOS_P3_IS_LC },
    [URDOS_CMD_UPDATE_BINARY] = { urdos_cmd_update_binary, URDOS_P3_IS_LC },
    [URDOS_CMD_UPDATE_RECORD] = { urdos_cmd_update_record, URDOS_P3_IS_LC },
    [URDOS_CMD_VERIFY_PIN] = { urdos_cmd_verify_pin, URDOS_P3_IS_LC },
    [URDOS_CMD_CHANGE_PIN] = { urdos_cmd_change_pin, URDOS_P3_IS_LC },
    [URDOS_CMD_DISABLE_PIN] = { urdos_cmd_disable_pin, URDOS_P3_IS_LC },
    [URDOS_CMD_ENABLE_PIN] = { urdos_cmd_enable_pin, URDOS_P3_IS_LC },
    [URDOS_CMD_UNBLOCK_PIN] = { urdos_cmd_unblock_pin, URDOS_P3_IS_LC },
    [URDOS_CMD_GET_RESPONSE] = { urdos_cmd_get_response, URDOS_P3_IS_LE },
    [URDOS_CMD_TERMINAL_CAPABILITY] = { urdos_cmd_terminal_capability, URDOS_P3_IS_LC },
    [URDOS_CMD_TERMINAL_PROFILE] = { urdos_cmd_terminal_profile, URDOS_P3_IS_LC },
    [URDOS_CMD_ENVELOPE] = { urdos_cmd_envelope, URDOS_P3_IS_LC },
    [URDOS_CMD_FETCH] = { urdos_cmd_fetch, URDOS_P3_IS_LE },
    [URDOS_CMD_TERMINAL_RESPONSE] = { urdos_cmd_terminal_response, URDOS_P3_IS_LC },
    [URDOS_CMD_AUTHENTICATE] = { urdos_cmd_authenticate, URDOS_P3_IS_LC },
    /* The odd instruction code: contexts with TLV data in chained blocks (clause 11.1.16). */
    [URDOS_CMD_AUTHENTICATE_ODD] = { urdos_cmd_authenticate_odd, URDOS_P3_IS_LE_ON_P1_RESPONSE_BLOCK },
    [URDOS_CMD_DEACTIVATE_FILE] = { urdos_cmd_deactivate_file, URDOS_P3_IS_LC },
    [URDOS_CMD_ACTIVATE_FILE] = { urdos_cmd_activate_file, URDOS_P3_IS_LC },
    [URDOS_CMD_INCREASE] = { urdos_cmd_increase, URDOS_P3_IS_LC },
    [URDOS_CMD_MANAGE_CHANNEL] = { urdos_cmd_manage_channel, URDOS_P3_IS_LE_OR_ABSENT },
    [URDOS_CMD_GET_CHALLENGE] = { urdos_cmd_get_challenge, URDOS_P3_IS_LE },
    [URDOS_CMD_GET_IDENTITY] = { urdos_cmd_get_identity, URDOS_P3_IS_LE },
    [URDOS_CMD_RETRIEVE_DATA] = { urdos_cmd_retrieve_data, URDOS_P3_IS_LC_ON_FIRST_BLOCK },
    [URDOS_CMD_SET_DATA] = { urdos_cmd_set_data, URDOS_P3_IS_LC },
    /* TS 102 222 v17.1 clauses 6.3, 6.4 and 6.10. */
    [URDOS_CMD_CREATE_FILE] = { urdos_cmd_create_file, URDOS_P3_IS_LC },
    [URDOS_CMD_DELETE_FILE] = { urdos_cmd_delete_file, URDOS_P3_IS_LC },
    [URDOS_CMD_RESIZE_FILE] = { urdos_cmd_resize_file, URDOS_P3_IS_LC },
    /* TS 102 222 v17.1 clauses 6.7 to 6.9 (Tables 10, 12, 14: no data, no Le, a header alone or P3 '00', C11). */
    [URDOS_CMD_TERMINATE_DF] = { urdos_cmd_terminate_df, URDOS_P3_IS_LC },
    [URDOS_CMD_TERMINATE_EF] = { urdos_cmd_terminate_ef, URDOS_P3_IS_LC },
    [URDOS_CMD_TERMINATE_CARD_USAGE] = { urdos_cmd_terminate_card_usage, URDOS_P3_IS_LC },
    /* TS 102 221 v18.4 clause 11.1.22: Lc '04' and Le '0A' to suspend, Lc '08' to resume (C9). */
    [URDOS_CMD_SUSPEND_UICC] = { urdos_cmd_suspend_uicc, URDOS_P3_IS_LC },
    [URDOS_CMD_STORE_DATA] = { urdos_cmd_store_data, URDOS_P3_IS_LC },
    [URDOS_CMD_INITIALIZE_UPDATE] = { urdos_cmd_initialize_update, URDOS_P3_IS_LC },
    /* TS 102 221 v18.4 clauses 11.1.20 and 11.1.21: the secure channel of TS 102 484 v11.2. */
    [URDOS_CMD_MANAGE_SECURE_CHANNEL] = { urdos_cmd_manage_secure_channel, URDOS_P3_IS_LE_ON_RESPONSE_BLOCK },
    [URDOS_CMD_TRANSACT_DATA] = { urdos_cmd_transact_data, URDOS_P3_BY_SESSION_CONTROL },
};

bool urdos_p3_is_le(uint8_t p3_use, uint8_t p2)
{
    return urdos_p3_is_le_header(p3_use, 0x00u, p2);
}

bool urdos_p3_is_le_header(uint8_t p3_use, uint8_t p1, uint8_t p2)
{
    if (p3_use == URDOS_P3_IS_LC_ON_FIRST_BLOCK) {
        /* Table 11.35: b8 clear is a next or a repeated block; set, a first block or RFU, which the handler refuses. */
        return (p2 & 0x80u) == 0u;
    }
    if (p3_use == URDOS_P3_IS_LE_ON_RESPONSE_BLOCK) {
        /* Table 11.21b: b6 set is a block of response data; '11X' is RFU, which the handler refuses. */
        return (p2 & 0x20u) != 0u;
    }
    if (p3_use == URDOS_P3_BY_SESSION_CONTROL) {
        /* Table 11.30, b3: "1: Command contains data". */
        return (p1 & 0x04u) == 0u;
    }
    if (p3_use == URDOS_P3_IS_LE_ON_P1_RESPONSE_BLOCK) {
        /* Table 11.18a: b8 to b6 '101', '001' and '011' are blocks of the response data, '100', '000' and '010' of the authentication data. */
        return (p1 & 0x20u) != 0u;
    }
    return p3_use == URDOS_P3_IS_LE || p3_use == URDOS_P3_IS_LE_OR_ABSENT;
}

bool urdos_p3_may_be_absent(uint8_t p3_use)
{
    return p3_use == URDOS_P3_IS_LE_OR_ABSENT || p3_use == URDOS_P3_BY_SESSION_CONTROL;
}

/* The rows without a handler, each with its reason. */
const uint8_t urdos_cmd_absent[URDOS_CMD_COUNT] = {
    [URDOS_CMD_EXCHANGE_CAPABILITIES] = URDOS_ABSENT_NOT_SSP,
    [URDOS_CMD_MANAGE_LSI] = URDOS_ABSENT_LSE_BASE,
};
