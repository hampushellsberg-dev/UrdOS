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

/* UrdOS: the instruction table. One home for TS 102 221 v18.4 clause 10.1.2, Table 10.5, and TS 102 222 v17.1 Table 1. */
#ifndef URDOS_INS_H
#define URDOS_INS_H

#include <stdint.h>

/* The three class columns of Table 10.5. */
typedef enum {
    URDOS_INS_CLASS_INTERINDUSTRY = 1, /* '0X' or '4X' or '6X' */
    URDOS_INS_CLASS_PROPRIETARY,       /* '8X' or 'CX' or 'EX' */
    URDOS_INS_CLASS_80                 /* '80' only */
} urdos_ins_class;

/*
 * X(command, INS, class column)
 * 32 commands on 33 rows: AUTHENTICATE has the two instruction codes '88' and '89'.
 * tests/test_tables.c enumerates the rows against its own transcription of the table.
 */
#define URDOS_INS_TABLE(X)                                    \
    X(SELECT, 0xA4u, URDOS_INS_CLASS_INTERINDUSTRY)           \
    X(STATUS, 0xF2u, URDOS_INS_CLASS_PROPRIETARY)             \
    X(READ_BINARY, 0xB0u, URDOS_INS_CLASS_INTERINDUSTRY)      \
    X(UPDATE_BINARY, 0xD6u, URDOS_INS_CLASS_INTERINDUSTRY)    \
    X(READ_RECORD, 0xB2u, URDOS_INS_CLASS_INTERINDUSTRY)      \
    X(UPDATE_RECORD, 0xDCu, URDOS_INS_CLASS_INTERINDUSTRY)    \
    X(SEARCH_RECORD, 0xA2u, URDOS_INS_CLASS_INTERINDUSTRY)    \
    X(INCREASE, 0x32u, URDOS_INS_CLASS_PROPRIETARY)           \
    X(RETRIEVE_DATA, 0xCBu, URDOS_INS_CLASS_PROPRIETARY)      \
    X(SET_DATA, 0xDBu, URDOS_INS_CLASS_PROPRIETARY)           \
    X(VERIFY_PIN, 0x20u, URDOS_INS_CLASS_INTERINDUSTRY)       \
    X(CHANGE_PIN, 0x24u, URDOS_INS_CLASS_INTERINDUSTRY)       \
    X(DISABLE_PIN, 0x26u, URDOS_INS_CLASS_INTERINDUSTRY)      \
    X(ENABLE_PIN, 0x28u, URDOS_INS_CLASS_INTERINDUSTRY)       \
    X(UNBLOCK_PIN, 0x2Cu, URDOS_INS_CLASS_INTERINDUSTRY)      \
    X(DEACTIVATE_FILE, 0x04u, URDOS_INS_CLASS_INTERINDUSTRY)  \
    X(ACTIVATE_FILE, 0x44u, URDOS_INS_CLASS_INTERINDUSTRY)    \
    X(AUTHENTICATE, 0x88u, URDOS_INS_CLASS_INTERINDUSTRY)     \
    X(AUTHENTICATE_ODD, 0x89u, URDOS_INS_CLASS_INTERINDUSTRY) \
    X(GET_CHALLENGE, 0x84u, URDOS_INS_CLASS_INTERINDUSTRY)    \
    X(TERMINAL_CAPABILITY, 0xAAu, URDOS_INS_CLASS_PROPRIETARY) \
    X(TERMINAL_PROFILE, 0x10u, URDOS_INS_CLASS_80)            \
    X(ENVELOPE, 0xC2u, URDOS_INS_CLASS_80)                    \
    X(FETCH, 0x12u, URDOS_INS_CLASS_80)                       \
    X(TERMINAL_RESPONSE, 0x14u, URDOS_INS_CLASS_80)           \
    X(MANAGE_CHANNEL, 0x70u, URDOS_INS_CLASS_INTERINDUSTRY)   \
    X(MANAGE_SECURE_CHANNEL, 0x73u, URDOS_INS_CLASS_INTERINDUSTRY) \
    X(TRANSACT_DATA, 0x75u, URDOS_INS_CLASS_INTERINDUSTRY)    \
    X(SUSPEND_UICC, 0x76u, URDOS_INS_CLASS_80)                \
    X(GET_IDENTITY, 0x78u, URDOS_INS_CLASS_PROPRIETARY)       \
    X(EXCHANGE_CAPABILITIES, 0x7Au, URDOS_INS_CLASS_80)       \
    X(MANAGE_LSI, 0x7Cu, URDOS_INS_CLASS_80)                  \
    X(GET_RESPONSE, 0xC0u, URDOS_INS_CLASS_INTERINDUSTRY)

/*
 * X(command, INS, class column): TS 102 222 v17.1 clause 6.1, Table 1, whole. Of its eight commands DEACTIVATE FILE and
 * ACTIVATE FILE are Table 10.5's rows above, the same codes (its clauses 6.5 and 6.6 refer to TS 102 221); the six
 * others are here, CLA '0X' or '4X' in the interindustry column and RESIZE FILE's '8X' or 'CX' in the proprietary one.
 * tests/test_tables.c enumerates the rows against its own transcription of the table.
 */
#define URDOS_INS_TABLE_TS102222(X)                                \
    X(CREATE_FILE, 0xE0u, URDOS_INS_CLASS_INTERINDUSTRY)           \
    X(DELETE_FILE, 0xE4u, URDOS_INS_CLASS_INTERINDUSTRY)           \
    X(TERMINATE_DF, 0xE6u, URDOS_INS_CLASS_INTERINDUSTRY)          \
    X(TERMINATE_EF, 0xE8u, URDOS_INS_CLASS_INTERINDUSTRY)          \
    X(TERMINATE_CARD_USAGE, 0xFEu, URDOS_INS_CLASS_INTERINDUSTRY)  \
    X(RESIZE_FILE, 0xD4u, URDOS_INS_CLASS_PROPRIETARY)

/*
 * X(command, INS, class column): the commands of a security domain, GlobalPlatform Card Specification v2.4 clause 11.
 * STORE DATA is its Table 11-88: CLA '80' to '8F', 'C0' to 'CF' or 'E0' to 'EF', INS 'E2'. One row: it is the command
 * that carries ES10 to the ISD-R (SGP.22 v2.7 clause 5.7.2); the others come with the domains that have them.
 */
#define URDOS_INS_TABLE_GP(X) X(STORE_DATA, 0xE2u, URDOS_INS_CLASS_PROPRIETARY) \
    X(INITIALIZE_UPDATE, 0x50u, URDOS_INS_CLASS_PROPRIETARY)

typedef enum {
#define URDOS_INS_ENUM(name, ins, klass) URDOS_CMD_##name,
    URDOS_INS_TABLE(URDOS_INS_ENUM)
    URDOS_INS_TABLE_TS102222(URDOS_INS_ENUM)
    URDOS_INS_TABLE_GP(URDOS_INS_ENUM)
#undef URDOS_INS_ENUM
    URDOS_CMD_COUNT
} urdos_cmd_id;

typedef struct {
    uint8_t ins;
    uint8_t ins_class; /* urdos_ins_class */
} urdos_ins_row;

extern const urdos_ins_row urdos_ins_rows[URDOS_CMD_COUNT];

#endif
