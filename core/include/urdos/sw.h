/* SPDX-License-Identifier: GPL-3.0-or-later OR Apache-2.0
 * -----------------------------------------------------------------------------
 * This file is offered under either of two licences, at your choice,
 * as the SPDX line above says. UrdOS carries the full text of each: the
 * one in its LICENSE file, the other in the LICENSES folder. Each gives
 * its terms in full.
 *
 * It is one of UrdOS's interface headers that the applet runtime VefrRT
 * builds against. UrdOS's NOTICE file lists them under its interface
 * headers notice.
 *
 * The projects:
 * UrdOS: https://github.com/hampushellsberg-dev/UrdOS
 * VefrRT: https://github.com/hampushellsberg-dev/VefrRT
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */

/* UrdOS: status words. One home for TS 102 221 v18.4 clause 10.2.1, Tables 10.7 to 10.15. */
#ifndef URDOS_SW_H
#define URDOS_SW_H

#include <stdint.h>

typedef uint16_t urdos_sw;

/*
 * X(name, value, mask, table)
 * mask 0xFFFF: the row is one status word.  A narrower mask: the row is a family
 * ('91 XX', '63 CX', ...) and the value is its fixed part.
 * 48 rows; tests/test_tables.c enumerates them against its own transcription.
 */
#define URDOS_SW_TABLE(X)                                               \
    /* Table 10.7: normal processing */                                 \
    X(OK, 0x9000u, 0xFFFFu, "10.7")                                     \
    X(OK_PROACTIVE, 0x9100u, 0xFF00u, "10.7")                           \
    X(OK_DATA_TRANSFER, 0x9200u, 0xFF00u, "10.7")                       \
    /* Table 10.8: postponed processing */                              \
    X(TOOLKIT_BUSY, 0x9300u, 0xFFFFu, "10.8")                           \
    /* Table 10.9: warnings */                                          \
    X(WARN_NO_INFO, 0x6200u, 0xFFFFu, "10.9")                           \
    X(WARN_DATA_CORRUPTED, 0x6281u, 0xFFFFu, "10.9")                    \
    X(WARN_END_REACHED, 0x6282u, 0xFFFFu, "10.9")                       \
    X(WARN_FILE_INVALIDATED, 0x6283u, 0xFFFFu, "10.9")                  \
    X(WARN_FILE_TERMINATED, 0x6285u, 0xFFFFu, "10.9")                   \
    X(WARN_MORE_DATA, 0x62F1u, 0xFFFFu, "10.9")                         \
    X(WARN_MORE_DATA_PROACTIVE, 0x62F2u, 0xFFFFu, "10.9")               \
    X(WARN_RESPONSE_AVAILABLE, 0x62F3u, 0xFFFFu, "10.9")                \
    X(WARN_MORE_EXPECTED, 0x63F1u, 0xFFFFu, "10.9")                     \
    X(WARN_MORE_EXPECTED_PROACTIVE, 0x63F2u, 0xFFFFu, "10.9")           \
    X(WARN_RETRIES, 0x63C0u, 0xFFF0u, "10.9")                           \
    /* Table 10.10: execution errors */                                 \
    X(EXEC_MEMORY_UNCHANGED, 0x6400u, 0xFFFFu, "10.10")                 \
    X(EXEC_MEMORY_CHANGED, 0x6500u, 0xFFFFu, "10.10")                   \
    X(EXEC_MEMORY_PROBLEM, 0x6581u, 0xFFFFu, "10.10")                   \
    /* Table 10.11: checking errors */                                  \
    X(WRONG_LENGTH, 0x6700u, 0xFFFFu, "10.11")                          \
    X(WRONG_LENGTH_SPECIFIC, 0x6700u, 0xFF00u, "10.11")                 \
    X(WRONG_P1P2, 0x6B00u, 0xFFFFu, "10.11")                            \
    X(INS_NOT_SUPPORTED, 0x6D00u, 0xFFFFu, "10.11")                     \
    X(CLA_NOT_SUPPORTED, 0x6E00u, 0xFFFFu, "10.11")                     \
    X(TECHNICAL_PROBLEM, 0x6F00u, 0xFFFFu, "10.11")                     \
    X(TECHNICAL_PROBLEM_SPECIFIC, 0x6F00u, 0xFF00u, "10.11")            \
    /* Table 10.12: functions in CLA not supported */                   \
    X(CLA_FUNCTION_NO_INFO, 0x6800u, 0xFFFFu, "10.12")                  \
    X(CHANNEL_NOT_SUPPORTED, 0x6881u, 0xFFFFu, "10.12")                 \
    X(SM_NOT_SUPPORTED, 0x6882u, 0xFFFFu, "10.12")                      \
    /* Table 10.13: command not allowed */                              \
    X(NOT_ALLOWED_NO_INFO, 0x6900u, 0xFFFFu, "10.13")                   \
    X(INCOMPATIBLE_FILE_STRUCTURE, 0x6981u, 0xFFFFu, "10.13")           \
    X(SECURITY_NOT_SATISFIED, 0x6982u, 0xFFFFu, "10.13")                \
    X(AUTH_METHOD_BLOCKED, 0x6983u, 0xFFFFu, "10.13")                   \
    X(REFERENCED_DATA_INVALIDATED, 0x6984u, 0xFFFFu, "10.13")           \
    X(CONDITIONS_NOT_SATISFIED, 0x6985u, 0xFFFFu, "10.13")              \
    X(NO_EF_SELECTED, 0x6986u, 0xFFFFu, "10.13")                        \
    X(SECURE_CHANNEL_NOT_SATISFIED, 0x6989u, 0xFFFFu, "10.13")          \
    /* Table 10.14: wrong parameters */                                 \
    X(INCORRECT_DATA, 0x6A80u, 0xFFFFu, "10.14")                        \
    X(FUNCTION_NOT_SUPPORTED, 0x6A81u, 0xFFFFu, "10.14")                \
    X(FILE_NOT_FOUND, 0x6A82u, 0xFFFFu, "10.14")                        \
    X(RECORD_NOT_FOUND, 0x6A83u, 0xFFFFu, "10.14")                      \
    X(NOT_ENOUGH_MEMORY, 0x6A84u, 0xFFFFu, "10.14")                     \
    X(INCORRECT_P1P2, 0x6A86u, 0xFFFFu, "10.14")                        \
    X(LC_INCONSISTENT, 0x6A87u, 0xFFFFu, "10.14")                       \
    X(REFERENCED_DATA_NOT_FOUND, 0x6A88u, 0xFFFFu, "10.14")             \
    /* Table 10.15: application errors */                               \
    X(INCREASE_MAX_REACHED, 0x9850u, 0xFFFFu, "10.15")                  \
    X(AUTHENTICATION_ERROR, 0x9862u, 0xFFFFu, "10.15")                  \
    X(SECURITY_SESSION_EXPIRED, 0x9863u, 0xFFFFu, "10.15")              \
    X(SUSPENSION_TIME_TOO_LONG, 0x9864u, 0xFFFFu, "10.15")

/*
 * The status words of TS 102 222 v17.1 Tables 6, 9 and 19 (CREATE FILE, DELETE FILE, RESIZE FILE) that none of the
 * tables above has. Their other rows are words of the tables above.
 */
#define URDOS_SW_TABLE_TS102222(X)                                      \
    X(FILE_ID_EXISTS, 0x6A89u, 0xFFFFu, "TS 102 222 6")                 \
    X(DF_NAME_EXISTS, 0x6A8Au, 0xFFFFu, "TS 102 222 6")

enum {
#define URDOS_SW_ENUM(name, value, mask, table) URDOS_SW_##name = value,
    URDOS_SW_TABLE(URDOS_SW_ENUM)
    URDOS_SW_TABLE_TS102222(URDOS_SW_ENUM)
#undef URDOS_SW_ENUM
    URDOS_SW_ROWS_END = 0
};

/* Procedure bytes of TS 102 221 v18.4 clause 7.3.1.1.5 as they appear at APDU level. */
#define URDOS_SW_RESPONSE_LENGTH(n) ((urdos_sw)(0x6100u | ((unsigned)(n) & 0xFFu)))
#define URDOS_SW_REPEAT_WITH_LE(n) ((urdos_sw)(0x6C00u | ((unsigned)(n) & 0xFFu)))

/*
 * 3GPP TS 31.102 v19.5 clause 7.3.1 and TS 31.103 v19 clause 7.1.3.1 give '98 64' a meaning of their
 * own for AUTHENTICATE: "Authentication error, security context not supported".
 */
#define URDOS_SW_AUTH_CONTEXT_NOT_SUPPORTED ((urdos_sw)0x9864u)

/* '63 CX' of Table 10.9: X retries remaining. */
#define URDOS_SW_RETRIES_LEFT(n) ((urdos_sw)(0x63C0u | ((unsigned)(n) & 0x0Fu)))

#endif
