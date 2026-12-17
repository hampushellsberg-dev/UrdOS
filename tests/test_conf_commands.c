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
 * UrdOS tests: SELECT, STATUS, READ BINARY, UPDATE BINARY, READ RECORD and UPDATE RECORD by the
 * procedures of TS 102 230-2 v17.5 clauses 6.9.1.1 to 6.9.1.6, step by step.
 *
 * "PIN" is a level 1 key reference (TS 102 230-2 v17.5 clause 4.5.3), here PIN 1, and PIN 2 is
 * key reference '81'. The image has PIN 1 disabled, so a procedure that expects '69 82' before
 * VERIFY PIN enables it first; ENABLE PIN presents the value, and the reset of step 1 follows.
 * Unless a step says otherwise, Le of READ RECORD and Lc of UPDATE RECORD are the record length,
 * and READ BINARY and UPDATE BINARY start at offset '00 00' (clause 4.5.4).
 */
#include <string.h>

#include "check.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"
#define PIN1 "30303030FFFFFFFF"
#define PIN2 "39393939FFFFFFFF"

/* EF_TRANSPARENT ('6F0A', SFI '05') with the content of clause 6.9.1.3.2. */
#define TRANS_CONTENT "A1A2A3A4A5A6A7A8A90000"
/* EF_LINEARFIXED ('6F04', SFI '04'): four records of 15 bytes, clause 6.9.1.5.2. */
#define LF_LEN 15u
#define LF_LAST 4u
#define LF_SFI (0x04u << 3)
#define LF_1 "101112131415161718191A1B1C1D1E"
#define LF_2 "202122232425262728292A2B2C2D2E"
#define LF_SECOND_LAST "E0E1E2E3E4E5E6E7E8E9EAEBECEDEE"
#define LF_LAST_RECORD "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFE"
/* EF_CYCLIC ('6F0D'): four records of 3 bytes, clause 4.5.2.2.5. */
#define CY_LEN 3u
#define CY_LAST 4u

/* TS 102 221 v18.4 Table 11.11: b3 to b1 of P2. ABSOLUTE with P1 = '00' is CURRENT. */
#define NEXT 0x02u
#define PREVIOUS 0x03u
#define ABSOLUTE 0x04u

/* A command as a terminal at T=0 completes it: '6C XX' is sent again with P3 = XX, '61 XX' is fetched with GET RESPONSE. */
static unsigned exchange(const char *hex)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t n = hex_bytes(hex, apdu, sizeof(apdu));
    unsigned sw = run(apdu, n);

    if ((sw & 0xFF00u) == 0x6C00u && n == 5u) {
        apdu[4] = (uint8_t)(sw & 0xFFu);
        sw = run(apdu, n);
    }
    if ((sw & 0xFF00u) == 0x6100u) {
        uint8_t get[5] = { 0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu) };

        sw = run(get, sizeof(get));
    }
    return sw;
}

/* ---- the FCP template, TS 102 221 v18.4 clause 11.1.1.3 ---- */

typedef struct {
    uint8_t tag;
    const uint8_t *value;
    size_t len;
} fcp_object;

static fcp_object fcp[16];
static size_t fcp_count;

/*
 * The order of Table 11.3 (MF, DF or ADF) and of Table 11.4 (EF). '8C' and 'AB' share the row of
 * '8B'; a tag of neither table belongs after them (clause 11.1.1.3.0: "New data objects can be
 * added to the end").
 */
static const uint8_t TABLE_11_3[] = { 0x82, 0x83, 0x84, 0xA5, 0x8A, 0x8B, 0xC6, 0x81 };
static const uint8_t TABLE_11_4[] = { 0x82, 0x83, 0xA5, 0x8A, 0x8B, 0x80, 0x81, 0x88 };

/* The data objects of the FCP template the last command returned; false when it is none or a length runs past its end. */
static bool fcp_read(void)
{
    size_t data_len = (out_len >= 2u) ? out_len - 2u : 0u;
    size_t at;
    size_t end;

    fcp_count = 0u;
    if (data_len < 2u || out[0] != 0x62u) {
        return false;
    }
    if (out[1] == 0x81u) {
        if (data_len < 3u) {
            return false;
        }
        at = 3u;
        end = 3u + out[2];
    } else if (out[1] < 0x80u) {
        at = 2u;
        end = 2u + out[1];
    } else {
        return false;
    }
    if (end != data_len) {
        return false;
    }
    while (at < end) {
        if (end - at < 2u || out[at + 1u] >= 0x80u || out[at + 1u] > end - at - 2u || fcp_count == sizeof(fcp) / sizeof(fcp[0])) {
            return false;
        }
        fcp[fcp_count].tag = out[at];
        fcp[fcp_count].len = out[at + 1u];
        fcp[fcp_count].value = &out[at + 2u];
        fcp_count++;
        at += 2u + out[at + 1u];
    }
    return true;
}

static const fcp_object *fcp_find(uint8_t tag)
{
    size_t i;

    for (i = 0u; i < fcp_count; i++) {
        if (fcp[i].tag == tag) {
            return &fcp[i];
        }
    }
    return NULL;
}

static bool fcp_value_is(uint8_t tag, const char *hex)
{
    uint8_t expected[32];
    size_t n = hex_bytes(hex, expected, sizeof(expected));
    const fcp_object *o = fcp_find(tag);

    return o != NULL && o->len == n && memcmp(o->value, expected, n) == 0;
}

/* A constructed object of the FCP that holds a data object with this tag at its first level. */
static bool fcp_contains(uint8_t tag, uint8_t inner)
{
    const fcp_object *o = fcp_find(tag);
    size_t at = 0u;

    if (o == NULL) {
        return false;
    }
    while (at + 2u <= o->len) {
        if (o->value[at] == inner) {
            return true;
        }
        at += 2u + o->value[at + 1u];
    }
    return false;
}

/* How many of the three forms of security attributes the FCP has. */
static unsigned fcp_security_attributes(void)
{
    unsigned count = 0u;
    size_t i;

    for (i = 0u; i < fcp_count; i++) {
        if (fcp[i].tag == 0x8Bu || fcp[i].tag == 0x8Cu || fcp[i].tag == 0xABu) {
            count++;
        }
    }
    return count;
}

static bool fcp_in_order(const uint8_t *table, size_t rows)
{
    size_t last = 0u;
    bool first = true;
    size_t i;

    for (i = 0u; i < fcp_count; i++) {
        uint8_t tag = (fcp[i].tag == 0x8Cu || fcp[i].tag == 0xABu) ? 0x8Bu : fcp[i].tag;
        size_t row;

        row = 0u;
        while (row < rows && table[row] != tag) {
            row++;
        }
        if (!first && (row < last || (row == last && row != rows))) {
            return false;
        }
        first = false;
        last = row;
    }
    return true;
}

/*
 * What every directory step of clauses 6.9.1.1 and 6.9.1.2 asks of an FCP: '82' with the descriptor
 * of a DF ('38' or '78'), '8A', 'C6' holding a PS_DO ('90'), exactly one of '8C', 'AB', '8B'.
 */
static void check_directory_fcp(void)
{
    const fcp_object *o;

    CHECK(fcp_read());
    o = fcp_find(0x82u);
    CHECK(o != NULL && o->len >= 1u && (o->value[0] == 0x38u || o->value[0] == 0x78u));
    CHECK(fcp_find(0x8Au) != NULL);
    CHECK(fcp_contains(0xC6u, 0x90u));
    CHECK_EQ_U(fcp_security_attributes(), 1);
}

/* ---- records ---- */

static unsigned read_record(uint8_t number, uint8_t p2, uint8_t length)
{
    return RUN(0x00, 0xB2, number, p2, length);
}

/* UPDATE RECORD with one byte value in every place of the record. */
static unsigned update_record(uint8_t number, uint8_t p2, uint8_t value, uint8_t length)
{
    uint8_t apdu[5u + 255u];

    apdu[0] = 0x00u;
    apdu[1] = 0xDCu;
    apdu[2] = number;
    apdu[3] = p2;
    apdu[4] = length;
    memset(&apdu[5], value, length);
    return run(apdu, 5u + (size_t)length);
}

/* True when the response data of the last command is `length` times this byte. */
static bool data_filled(uint8_t value, size_t length)
{
    size_t i;

    if (out_len != length + 2u) {
        return false;
    }
    for (i = 0u; i < length; i++) {
        if (out[i] != value) {
            return false;
        }
    }
    return true;
}

static void select_usim(void)
{
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
}

/* The initial state of a procedure that needs the PIN, and its step 1: PIN 1 enabled, then the reset. */
static void reset_with_pin_enabled(void)
{
    fresh();
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
    urdos_card_reset(&card);
}

/* ---- clause 6.9.1.1.3: SELECT, procedure 1 ---- */
static void test_select_procedure_1(void)
{
    const fcp_object *o;

    fresh();
    /* Steps 2 and 3: DF.TELECOM. */
    CHECK_EQ_U(exchange("00 A4 00 04 02 7F10"), 0x9000);
    check_directory_fcp();
    CHECK(fcp_value_is(0x83u, "7F10"));
    CHECK(fcp_in_order(TABLE_11_3, sizeof(TABLE_11_3)));
    /* Steps 4 and 5: the MF, with the UICC characteristics in its proprietary information. */
    CHECK_EQ_U(exchange("00 A4 00 04 02 3F00"), 0x9000);
    check_directory_fcp();
    CHECK(fcp_value_is(0x83u, "3F00"));
    CHECK(fcp_contains(0xA5u, 0x80u));
    CHECK(fcp_in_order(TABLE_11_3, sizeof(TABLE_11_3)));
    /* Steps 6 and 7: EF.DIR, a linear fixed EF with record length and number of records in '82'. */
    CHECK_EQ_U(exchange("00 A4 00 04 02 2F00"), 0x9000);
    CHECK(fcp_read());
    o = fcp_find(0x82u);
    CHECK(o != NULL && o->len == 5u && (o->value[0] == 0x02u || o->value[0] == 0x42u));
    CHECK(fcp_value_is(0x83u, "2F00"));
    CHECK(fcp_find(0x8Au) != NULL);
    CHECK(fcp_find(0x80u) != NULL);
    CHECK_EQ_U(fcp_security_attributes(), 1);
    CHECK(fcp_in_order(TABLE_11_4, sizeof(TABLE_11_4)));
    /*
     * Steps 8 and 9: after a selection the record pointer is undefined (TS 102 221
     * v18.4 clause 11.1.1.1), so CURRENT has no record: '6A 83', record not found.
     */
    CHECK_EQ_U(read_record(0x00, ABSOLUTE, 0x18), 0x6A83);
    /* Steps 10 and 11. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(out_len, 2);
    /*
     * Steps 12 and 13: EF.ARR of DF.TELECOM by path from the MF. The step asks for the status word
     * alone and for tag '83' of an FCP, which such an answer does not have (TS 102 221 v18.4 Table
     * 11.2); both readings are run, with P2 = '0C' and '04'.
     */
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7F10 6F06"), 0x9000);
    CHECK_EQ_U(out_len, 2);
    CHECK_EQ_U(card.sel.ef, tree.telecom_arr);
    CHECK_EQ_U(exchange("00 A4 08 04 04 7F10 6F06"), 0x9000);
    CHECK(fcp_read());
    CHECK(fcp_value_is(0x83u, "6F06"));
    /* Steps 14 and 15: the parent of DF.TELECOM is the MF; the same two readings. */
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x03, 0x0C), 0x9000);
    CHECK_EQ_U(out_len, 2);
    CHECK_EQ_U(card.sel.df, tree.mf);
    CHECK_EQ_U(run_hex("00 A4 08 0C 04 7F10 6F06"), 0x9000);
    CHECK_EQ_U(exchange("00 A4 03 04 00"), 0x9000);
    CHECK(fcp_read());
    CHECK(fcp_value_is(0x83u, "3F00"));
    /*
     * Steps 16 and 17: the USIM by its AID. The step names Table 11.4, the table of an EF, which has
     * neither '84' nor 'C6'; the FCP of an ADF is held to Table 11.3 (TS 102 221 v18.4 clause
     * 11.1.1.3.1).
     */
    CHECK_EQ_U(exchange("00 A4 04 04 0C " USIM), 0x9000);
    check_directory_fcp();
    CHECK(fcp_value_is(0x84u, USIM));
    CHECK(fcp_in_order(TABLE_11_3, sizeof(TABLE_11_3)));
    /* Steps 18 and 19: with an empty data field the MF is the current directory (TS 102 221 v18.4 clause 11.1.1.2). */
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x0C), 0x9000);
    CHECK_EQ_U(out_len, 2);
    CHECK_EQ_U(card.sel.df, tree.mf);
}

/* ---- clause 6.9.1.1.4: SELECT, procedure 2 ---- */
static void test_select_procedure_2(void)
{
    fresh();
    /* Step 2. */
    select_usim();
    /* Steps 3 and 4. */
    CHECK_EQ_U(RUN(0x00, 0xA4, 0x00, 0x0C), 0x9000);
    CHECK_EQ_U(out_len, 2);
    /* Steps 5 and 6: the current directory is the MF, also with an application active. */
    CHECK_EQ_U(exchange("80 F2 00 00 00"), 0x9000);
    CHECK(fcp_read());
    CHECK(fcp_value_is(0x83u, "3F00"));
}

/* ---- clause 6.9.1.2.3: STATUS ---- */
static void test_status_procedure(void)
{
    fresh();
    /* Steps 2 and 3: the FCP of the MF. */
    CHECK_EQ_U(exchange("80 F2 00 00 00"), 0x9000);
    check_directory_fcp();
    CHECK(fcp_value_is(0x83u, "3F00"));
    CHECK(fcp_contains(0xA5u, 0x80u));
    /* Steps 4 to 6. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(exchange("80 F2 00 00 00"), 0x9000);
    check_directory_fcp();
    CHECK(fcp_value_is(0x83u, "7F10"));
    /*
     * Steps 7 and 8: no application is active, so there is no DF
     * name: '69 00', command not allowed, no information given.
     */
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x01, 0x00), 0x6900);
    /* Steps 9 to 11. */
    select_usim();
    CHECK_EQ_U(exchange("80 F2 00 00 00"), 0x9000);
    check_directory_fcp();
    CHECK(fcp_value_is(0x84u, USIM));
    /* Steps 12 to 14: DF_SUBDIR is DF_GSMACCESS ('5F3B'), one of those clause 6.9.1.2.1 names for a USIM. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5F3B"), 0x9000);
    CHECK_EQ_U(exchange("80 F2 00 00 00"), 0x9000);
    check_directory_fcp();
    CHECK(fcp_value_is(0x83u, "5F3B"));
    /* Steps 15 and 16. */
    CHECK_EQ_U(exchange("80 F2 00 01 00"), 0x9000);
    CHECK(data_is("84 0C " USIM));
    /* Steps 17 and 18. */
    CHECK_EQ_U(RUN(0x80, 0xF2, 0x00, 0x0C, 0x00), 0x9000);
    CHECK_EQ_U(out_len, 2);
    /* Steps 19 to 21: DF.TELECOM is not reachable by identifier from DF_GSMACCESS; it is selected by path from the MF. */
    CHECK_EQ_U(run_hex("00 A4 08 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(exchange("80 F2 00 00 00"), 0x9000);
    check_directory_fcp();
    CHECK(fcp_value_is(0x83u, "7F10"));
    /* Steps 22 and 23: the application stays active outside its ADF. */
    CHECK_EQ_U(exchange("80 F2 00 01 00"), 0x9000);
    CHECK(data_is("84 0C " USIM));
}

/* ---- clause 6.9.1.3.3: READ BINARY ---- */
static void test_read_binary_procedure(void)
{
    reset_with_pin_enabled();
    /* Steps 2 to 5. */
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0A"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x0B), 0x6982);
    /* Steps 6 to 8. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x0B), 0x9000);
    CHECK(data_is(TRANS_CONTENT));
    /* Steps 9 and 10. */
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x01), 0x9000);
    CHECK(data_is("A1"));
    /* Steps 11 and 12. */
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x01, 0x0A), 0x9000);
    CHECK(data_is("A2A3A4A5A6A7A8A90000"));
    /*
     * Steps 13 to 15: EF_AD stands for another transparent EF of the application, which clause
     * 6.9.1.3.1 does not name; EF_IMSI ('6F07'), EF_TRANS_2 of clause 4.5.2.3.1.
     */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x85, 0x00, 0x0B), 0x9000);
    CHECK(data_is(TRANS_CONTENT));
    /* Steps 16 to 19: '69 81', command incompatible with file structure. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2F00"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x01), 0x6981);
}

/* ---- clause 6.9.1.4.3: UPDATE BINARY ---- */
static void test_update_binary_procedure(void)
{
    reset_with_pin_enabled();
    /* Steps 2 to 5. */
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0A"), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 00 00 0B FFFFFFFFFFFFFFFFFF0000"), 0x6982);
    /* Steps 6 to 8: the refused command wrote nothing. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x0B), 0x9000);
    CHECK(data_is(TRANS_CONTENT));
    /* Steps 9 to 12. */
    CHECK_EQ_U(run_hex("00 D6 00 00 0B FFFFFFFFFFFFFFFFFF0000"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x0B), 0x9000);
    CHECK(data_is("FFFFFFFFFFFFFFFFFF0000"));
    /* Steps 13 to 15. */
    CHECK_EQ_U(run_hex("00 D6 00 00 01 E4"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x0B), 0x9000);
    CHECK(data_is("E4FFFFFFFFFFFFFFFF0000"));
    /* Steps 16 to 18. */
    CHECK_EQ_U(run_hex("00 D6 00 01 01 E5"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x0B), 0x9000);
    CHECK(data_is("E4E5FFFFFFFFFFFFFF0000"));
    /*
     * Steps 19 to 22: EF_TRANS_SELECT is EF_TRANS_2 (clause 6.9.1.4.1 d)), EF_IMSI ('6F07') by
     * clause 4.5.2.3.1. The update by SFI makes EF_TRANSPARENT the current EF, which step 21 reads.
     */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 85 00 01 D1"), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x0B), 0x9000);
    CHECK(data_is("D1E5FFFFFFFFFFFFFF0000"));
    /* Steps 23 to 25: EF_LINEARFIXED is EF_LF_1 ('6F0B', clause 6.9.1.4.1 d)); '69 81', command incompatible with file structure. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000);
    CHECK_EQ_U(run_hex("00 D6 00 00 01 D2"), 0x6981);
    /* Step 26. */
    CHECK_EQ_U(run_hex("00 D6 85 00 0B " TRANS_CONTENT), 0x9000);
    /* Beyond the procedure: the content is back, and EF_LF_1 was not written. */
    CHECK_EQ_U(RUN(0x00, 0xB0, 0x00, 0x00, 0x0B), 0x9000);
    CHECK(data_is(TRANS_CONTENT));
    CHECK_EQ_U(read_record(0x01, 0x5Cu, 0x14), 0x9000);
    CHECK(data_is("A0A1A2B0B1B2A0A1A2A0A1A2FFA0A1A2A3A4A5A6"));
}

/* ---- clause 6.9.1.5.3: READ RECORD, procedure 1 (CURRENT and ABSOLUTE mode) ---- */
static void test_read_record_procedure_1(void)
{
    reset_with_pin_enabled();
    /* Steps 2 to 5. */
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F04"), 0x9000);
    CHECK_EQ_U(read_record(0x01, ABSOLUTE, LF_LEN), 0x6982);
    /* Steps 6 to 8. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(read_record(0x01, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_is(LF_1));
    /* Steps 9 to 11: with no record pointer, NEXT reads the first record. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F04"), 0x9000);
    CHECK_EQ_U(read_record(0x00, NEXT, LF_LEN), 0x9000);
    CHECK(data_is(LF_1));
    /* Steps 12 and 13. */
    CHECK_EQ_U(read_record(0x02, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_is(LF_2));
    /* Steps 14 and 15: ABSOLUTE did not move the pointer. */
    CHECK_EQ_U(read_record(0x00, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_is(LF_1));
    /* Steps 16 and 17. */
    CHECK_EQ_U(read_record(0x00, NEXT, LF_LEN), 0x9000);
    CHECK(data_is(LF_2));
    /* Steps 18 and 19. */
    CHECK_EQ_U(read_record(LF_LAST, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_is(LF_LAST_RECORD));
    /* Steps 20 and 21. */
    CHECK_EQ_U(read_record(LF_LAST + 1u, ABSOLUTE, LF_LEN), 0x6A83);
    /* Steps 22 and 23: neither ABSOLUTE nor the failed command moved the pointer. */
    CHECK_EQ_U(read_record(0x00, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_is(LF_2));
    /* Steps 24 to 26. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0D"), 0x9000);
    CHECK_EQ_U(read_record(0x00, NEXT, CY_LEN), 0x9000);
    CHECK(data_is("000001"));
    /* Steps 27 and 28. */
    CHECK_EQ_U(read_record(0x00, ABSOLUTE, CY_LEN), 0x9000);
    CHECK(data_is("000001"));
    /* Steps 29 and 30. */
    CHECK_EQ_U(read_record(0x03, ABSOLUTE, CY_LEN), 0x9000);
    CHECK(data_is("000003"));
    /* Steps 31 and 32. */
    CHECK_EQ_U(read_record(CY_LAST + 1u, ABSOLUTE, CY_LEN), 0x6A83);
    /* Steps 33 and 34. */
    CHECK_EQ_U(read_record(0x00, ABSOLUTE, CY_LEN), 0x9000);
    CHECK(data_is("000001"));
}

/* ---- clause 6.9.1.5.4: READ RECORD, procedure 2 (NEXT and PREVIOUS mode) ---- */
static void test_read_record_procedure_2(void)
{
    reset_with_pin_enabled();
    /* Steps 2 to 4. */
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F04"), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    /* Steps 5 to 8. */
    CHECK_EQ_U(read_record(0x00, NEXT, LF_LEN), 0x9000);
    CHECK(data_is(LF_1));
    CHECK_EQ_U(read_record(0x00, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_is(LF_1));
    /* Steps 9 to 12. */
    CHECK_EQ_U(read_record(0x00, NEXT, LF_LEN), 0x9000);
    CHECK(data_is(LF_2));
    CHECK_EQ_U(read_record(0x00, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_is(LF_2));
    /* Steps 13 to 15: with no record pointer, PREVIOUS reads the last record (TS 102 221 v18.4 clause 11.1.5.1). */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F04"), 0x9000);
    CHECK_EQ_U(read_record(0x00, PREVIOUS, LF_LEN), 0x9000);
    CHECK(data_is(LF_LAST_RECORD));
    /* Steps 16 to 19: NEXT at the last record of a linear fixed EF reads nothing and leaves the pointer. */
    CHECK_EQ_U(read_record(0x00, NEXT, LF_LEN), 0x6A83);
    CHECK_EQ_U(read_record(0x00, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_is(LF_LAST_RECORD));
    /* Steps 20 and 21. */
    CHECK_EQ_U(read_record(0x00, PREVIOUS, LF_LEN), 0x9000);
    CHECK(data_is(LF_SECOND_LAST));
    /* Steps 22 to 28: PREVIOUS at the first record, the same. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F04"), 0x9000);
    CHECK_EQ_U(read_record(0x00, NEXT, LF_LEN), 0x9000);
    CHECK(data_is(LF_1));
    CHECK_EQ_U(read_record(0x00, PREVIOUS, LF_LEN), 0x6A83);
    CHECK_EQ_U(read_record(0x00, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_is(LF_1));
    /* Steps 29 to 33: a cyclic EF; with no pointer PREVIOUS reads the last record. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0D"), 0x9000);
    CHECK_EQ_U(read_record(0x00, PREVIOUS, CY_LEN), 0x9000);
    CHECK(data_is("000004"));
    CHECK_EQ_U(read_record(0x00, ABSOLUTE, CY_LEN), 0x9000);
    CHECK(data_is("000004"));
    /* Steps 34 to 37: from the last record NEXT is record 1, and from record 1 PREVIOUS is the last (TS 102 221 v18.4 clause 8.2.2.3). */
    CHECK_EQ_U(read_record(0x00, NEXT, CY_LEN), 0x9000);
    CHECK(data_is("000001"));
    CHECK_EQ_U(read_record(0x00, PREVIOUS, CY_LEN), 0x9000);
    CHECK(data_is("000004"));
}

/* ---- clause 6.9.1.5.5: READ RECORD, procedure 3 (SFI referencing) ---- */
static void test_read_record_procedure_3(void)
{
    reset_with_pin_enabled();
    /* Steps 2 and 3. */
    select_usim();
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    /*
     * Steps 4 and 5. No EF is selected, for which clause 4.5.4 gives Le = 1. With it the answer is
     * one byte and '61 XX', not '90 00' (TS 102 221 v18.4 clause 7.3.1.1.5.1 rule 3), and step 5
     * is reached only through GET RESPONSE; both readings are run. Neither sets the record pointer.
     */
    CHECK_EQ_U(read_record(0x01, LF_SFI | ABSOLUTE, 0x01), 0x610E);
    CHECK(data_is("10"));
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0E), 0x9000);
    CHECK(data_is("1112131415161718191A1B1C1D1E"));
    CHECK_EQ_U(read_record(0x01, LF_SFI | ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_is(LF_1));
    /*
     * Steps 6 and 7: the SFI made the file the current EF and reset its record pointer (TS 102 221
     * v18.4 clause 8.4.3), and ABSOLUTE did not set it: '6A 83', record not found.
     */
    CHECK_EQ_U(read_record(0x00, ABSOLUTE, LF_LEN), 0x6A83);
    /* Steps 8 and 9. */
    CHECK_EQ_U(read_record(0x00, NEXT, LF_LEN), 0x9000);
    CHECK(data_is(LF_1));
}

/* ---- clause 6.9.1.6.3: UPDATE RECORD, procedure 1 (CURRENT and ABSOLUTE mode) ---- */
static void test_update_record_procedure_1(void)
{
    reset_with_pin_enabled();
    /* Steps 2 to 5. */
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F04"), 0x9000);
    CHECK_EQ_U(update_record(0x01, ABSOLUTE, 0xC1, LF_LEN), 0x6982);
    /* Steps 6 to 10. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(update_record(0x01, ABSOLUTE, 0xC2, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(0x01, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xC2, LF_LEN));
    /* Steps 11 to 14: with no record pointer, NEXT updates the first record and sets the pointer to it. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F04"), 0x9000);
    CHECK_EQ_U(update_record(0x00, NEXT, 0xFF, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(0x01, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xFF, LF_LEN));
    /* Steps 15 to 17. */
    CHECK_EQ_U(update_record(0x02, ABSOLUTE, 0xC3, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(0x02, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xC3, LF_LEN));
    /* Steps 18 to 20: ABSOLUTE left the pointer at the first record. */
    CHECK_EQ_U(update_record(0x00, ABSOLUTE, 0xC4, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(0x01, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xC4, LF_LEN));
    /* Steps 21 to 23. */
    CHECK_EQ_U(update_record(0x00, NEXT, 0xC5, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(0x02, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xC5, LF_LEN));
    /* Steps 24 to 26. */
    CHECK_EQ_U(update_record(LF_LAST, ABSOLUTE, 0xC6, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(LF_LAST, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xC6, LF_LEN));
    /* Steps 27 and 28. */
    CHECK_EQ_U(update_record(LF_LAST + 1u, ABSOLUTE, 0xC7, LF_LEN), 0x6A83);
    /* Steps 29 to 31: the pointer is still at the second record. */
    CHECK_EQ_U(update_record(0x00, ABSOLUTE, 0xC8, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(0x02, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xC8, LF_LEN));
    /* Steps 32 and 33: the condition for UPDATE of EF_CYCLIC is PIN 2. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0D"), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    /*
     * Steps 34 to 39: only PREVIOUS is allowed for a cyclic file (TS 102 221
     * v18.4 clause 11.1.6.1): '69 81', command incompatible with file structure.
     */
    CHECK_EQ_U(update_record(0x00, ABSOLUTE, 0xC9, CY_LEN), 0x6981);
    CHECK_EQ_U(update_record(0x03, ABSOLUTE, 0xCA, CY_LEN), 0x6981);
    CHECK_EQ_U(update_record(0x00, NEXT, 0xCB, CY_LEN), 0x6981);
    /* Steps 40 to 43: the oldest record takes the data and becomes record 1. */
    CHECK_EQ_U(update_record(0x00, PREVIOUS, 0xCC, CY_LEN), 0x9000);
    CHECK_EQ_U(read_record(0x01, ABSOLUTE, CY_LEN), 0x9000);
    CHECK(data_filled(0xCC, CY_LEN));
    /* Steps 44 and 45. */
    CHECK_EQ_U(run_hex("00 DC 00 03 03 000001"), 0x9000);
    /* Beyond the procedure: the record of step 40 is record 2 now, and the refused commands wrote nothing. */
    CHECK_EQ_U(read_record(0x01, ABSOLUTE, CY_LEN), 0x9000);
    CHECK(data_is("000001"));
    CHECK_EQ_U(read_record(0x02, ABSOLUTE, CY_LEN), 0x9000);
    CHECK(data_filled(0xCC, CY_LEN));
    CHECK_EQ_U(read_record(0x03, ABSOLUTE, CY_LEN), 0x9000);
    CHECK(data_is("000001"));
    CHECK_EQ_U(read_record(CY_LAST, ABSOLUTE, CY_LEN), 0x9000);
    CHECK(data_is("000002"));
}

/* ---- clause 6.9.1.6.4: UPDATE RECORD, procedure 2 (NEXT and PREVIOUS mode) ---- */
static void test_update_record_procedure_2(void)
{
    reset_with_pin_enabled();
    /* Steps 2 to 4. */
    select_usim();
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F04"), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    /* Steps 5 to 7. */
    CHECK_EQ_U(update_record(0x00, NEXT, 0xC2, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(0x01, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xC2, LF_LEN));
    /* Steps 8 to 10. */
    CHECK_EQ_U(update_record(0x00, ABSOLUTE, 0xC3, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(0x01, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xC3, LF_LEN));
    /* Steps 11 to 14. */
    CHECK_EQ_U(update_record(0x00, NEXT, 0xC4, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(0x02, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xC4, LF_LEN));
    /* Steps 15 to 17. */
    CHECK_EQ_U(update_record(0x00, ABSOLUTE, 0xC5, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(0x02, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xC5, LF_LEN));
    /* Steps 18 to 21: with no record pointer, PREVIOUS updates the last record. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F04"), 0x9000);
    CHECK_EQ_U(update_record(0x00, PREVIOUS, 0xC6, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(LF_LAST, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xC6, LF_LEN));
    /* Steps 22 and 23: NEXT at the last record updates nothing. */
    CHECK_EQ_U(update_record(0x00, NEXT, 0xC7, LF_LEN), 0x6A83);
    /* Steps 24 to 26: and left the pointer at the last record. */
    CHECK_EQ_U(update_record(0x00, ABSOLUTE, 0xC8, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(LF_LAST, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xC8, LF_LEN));
    /* Steps 27 to 30. */
    CHECK_EQ_U(update_record(0x00, PREVIOUS, 0xC9, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(LF_LAST - 1u, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xC9, LF_LEN));
    /* Steps 31 to 35: PREVIOUS at the first record updates nothing. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F04"), 0x9000);
    CHECK_EQ_U(update_record(0x00, NEXT, 0xCA, LF_LEN), 0x9000);
    CHECK_EQ_U(update_record(0x00, PREVIOUS, 0xCB, LF_LEN), 0x6A83);
    /* Steps 36 to 39: and left the pointer at the first record. */
    CHECK_EQ_U(update_record(0x00, ABSOLUTE, 0xCC, LF_LEN), 0x9000);
    CHECK_EQ_U(read_record(0x01, ABSOLUTE, LF_LEN), 0x9000);
    CHECK(data_filled(0xCC, LF_LEN));
}

/* ---- clause 6.9.1.6.5: UPDATE RECORD, procedure 3 (SFI referencing) ---- */
static void test_update_record_procedure_3(void)
{
    reset_with_pin_enabled();
    /* Steps 2 and 3. */
    select_usim();
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    /*
     * Steps 4 and 5: 'C0' in every byte, so Lc is the record length of the EF the
     * SFI names. The 1 of clause 4.5.4 for a command with no EF selected is no
     * complete record (TS 102 221 v18.4 clause 11.1.6.1): '67 00', wrong length.
     */
    CHECK_EQ_U(update_record(0x01, LF_SFI | ABSOLUTE, 0xC0, 0x01), 0x6700);
    CHECK_EQ_U(update_record(0x01, LF_SFI | ABSOLUTE, 0xC0, LF_LEN), 0x9000);
    /*
     * Steps 6 and 7: the SFI made the file the current EF and reset its record pointer (TS 102 221
     * v18.4 clause 8.4.3): '6A 83', record not found.
     */
    CHECK_EQ_U(read_record(0x00, ABSOLUTE, LF_LEN), 0x6A83);
    /* Steps 8 and 9. */
    CHECK_EQ_U(read_record(0x00, NEXT, LF_LEN), 0x9000);
    CHECK(data_filled(0xC0, LF_LEN));
}

void test_conf_commands(void)
{
    test_select_procedure_1();
    test_select_procedure_2();
    test_status_procedure();
    test_read_binary_procedure();
    test_update_binary_procedure();
    test_read_record_procedure_1();
    test_read_record_procedure_2();
    test_read_record_procedure_3();
    test_update_record_procedure_1();
    test_update_record_procedure_2();
    test_update_record_procedure_3();
}
