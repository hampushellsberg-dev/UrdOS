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
 * UrdOS tests: the procedures of TS 102 230-2 v17.5 clauses 6.7 (security features) and 6.8
 * (structure of commands and responses) step by step, on the reference image.
 *
 * Both ADFs of the image list key reference '01' as their PIN and '81' as their PIN2, and
 * no key reference '11': the universal PIN is not in this build, nor are access rules
 * referenced by security environment. The procedures that need either are not here;
 * conformance-security.tsv names each with its reason. A clause number alone is one of TS
 * 102 230-2 v17.5; a clause or table of TS 102 221 v18.4 is named with its document.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"
#define PIN1 "30303030FFFFFFFF"
#define PUK1 "3131313131313131"
#define PIN2 "39393939FFFFFFFF"
#define ADM1 "3535353535353535"
#define WRONG "31323334FFFFFFFF"

/* EF_LINEARFIXED of clause 6.7.6 (tree.key_lf): four records of 14 bytes. */
#define KEY_LF_RECORD 14u

/* The first procedure bytes of the last exchange() ('61 xx' or '6C xx'), 0 when it had none. */
static unsigned procedure_bytes;

/*
 * A command through the transport layer of a T = 0 terminal (TS 102 221 v18.4 clause 7.3.1.1):
 * '6C xx' resends the header with P3 = 'xx' (TS 102 221 v18.4 clause 7.3.1.1.5.1), '61 xx' asks
 * for the data with GET RESPONSE and P3 = 'xx' (TS 102 221 v18.4 clause 7.3.1.1.4). Procedure
 * bytes "should never be returned to the application layer" (TS 102 221 v18.4 clause 7.3.1.1.0):
 * the status that ends the exchange is that of the R-APDU, and out holds its data.
 */
static unsigned exchange(const char *hex)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t n = hex_bytes(hex, apdu, sizeof(apdu));
    unsigned sw = run(apdu, n);
    int rounds;

    procedure_bytes = 0u;
    for (rounds = 0; rounds < 4; rounds++) {
        if ((sw & 0xFF00u) == 0x6C00u && n == 5u) {
            procedure_bytes = (procedure_bytes == 0u) ? sw : procedure_bytes;
            apdu[4] = (uint8_t)(sw & 0xFFu);
            sw = run(apdu, n);
        } else if ((sw & 0xFF00u) == 0x6100u) {
            procedure_bytes = (procedure_bytes == 0u) ? sw : procedure_bytes;
            sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
        } else {
            break;
        }
    }
    return sw;
}

/* SELECT by DF name with the FCP returned (TS 102 221 v18.4 Table 11.2, P2 = '04'). */
static unsigned select_aid(const char *aid)
{
    char hex[64];

    snprintf(hex, sizeof(hex), "00 A4 04 04 0C %s", aid);
    return exchange(hex);
}

/* SELECT by file identifier with the FCP returned. */
static unsigned select_fid(unsigned fid)
{
    char hex[32];

    snprintf(hex, sizeof(hex), "00 A4 00 04 02 %04X", fid & 0xFFFFu);
    return exchange(hex);
}

/*
 * A data object of the FCP template in out (TS 102 221 v18.4 clause 11.1.1.3.0, Tables 11.3 and
 * 11.4): its value and length; false when the template does not hold it or cannot be read.
 */
static bool fcp_object(uint8_t tag, const uint8_t **value, size_t *len)
{
    size_t end;
    size_t i;

    if (out_len < 4u || out[0] != 0x62u || (size_t)out[1] + 2u != out_len - 2u) {
        return false;
    }
    end = (size_t)out[1] + 2u;
    for (i = 2u; i + 2u <= end; i += 2u + out[i + 1u]) {
        if (i + 2u + out[i + 1u] > end) {
            return false;
        }
        if (out[i] == tag) {
            *value = &out[i + 2u];
            *len = out[i + 1u];
            return true;
        }
    }
    return false;
}

static bool fcp_has(uint8_t tag)
{
    const uint8_t *value = NULL;
    size_t len = 0u;

    return fcp_object(tag, &value, &len);
}

/*
 * The PS template DO of the FCP in out (TS 102 221 v18.4 clause 9.5.2, Tables 9.5 and 9.6): 'C6'
 * whose first data object is the PS_DO '90'. Its value and length; false when there is none.
 */
static bool ps_template(const uint8_t **value, size_t *len)
{
    return fcp_object(0xC6u, value, len) && *len >= 2u && (*value)[0] == 0x90u;
}

/* Does the PS template DO in out list this key reference with a tag '83'? */
static bool ps_lists(uint8_t key_ref)
{
    const uint8_t *value = NULL;
    size_t len = 0u;
    size_t i;

    if (!ps_template(&value, &len)) {
        return false;
    }
    for (i = 0u; i + 2u <= len; i += 2u + value[i + 1u]) {
        if (i + 2u + value[i + 1u] > len) {
            return false;
        }
        if (value[i] == 0x83u && value[i + 1u] == 1u && value[i + 2u] == key_ref) {
            return true;
        }
    }
    return false;
}

/* The number of data objects in a template's value, 0 when it cannot be read whole. */
static size_t conditions_in(const uint8_t *value, size_t len)
{
    size_t count = 0u;
    size_t i;

    for (i = 0u; i < len; i += 2u + value[i + 1u]) {
        if (i + 2u > len || i + 2u + value[i + 1u] > len) {
            return 0u;
        }
        count++;
    }
    return count;
}

/*
 * One record of EF.ARR as TS 102 230-2 v17.5 clause 6.7.3.3 step 7 wants it: an access rule in
 * expanded format (TS 102 221 v18.4 clauses 9.2.6 and 9.2.7), that is AM_DOs (tags '80' to '8F',
 * TS 102 221 v18.4 clause 9.2.2) each followed by one or more SC_DOs, where the content of each
 * AM_DO is unique in the rule and an OR ('A0') or AND ('AF') template holds at least two
 * conditions (TS 102 221 v18.4 clause 9.2.4, RQ09_0203 and RQ09_0204); the rest of the record
 * 'FF'. A record of nothing but 'FF' is an unused one.
 */
static bool arr_record_well_formed(const uint8_t *rec, size_t len)
{
    size_t am_at[16];
    size_t am_count = 0u;
    size_t conditions = 0u;
    size_t i = 0u;
    size_t k;

    while (i < len && rec[i] != 0xFFu) {
        uint8_t tag = rec[i];
        size_t value_len;

        if (i + 2u > len || rec[i + 1u] > 0x7Fu || i + 2u + rec[i + 1u] > len) {
            return false;
        }
        value_len = rec[i + 1u];
        if (tag >= 0x80u && tag <= 0x8Fu) {
            if (am_count > 0u && conditions == 0u) {
                return false;
            }
            for (k = 0u; k < am_count; k++) {
                const uint8_t *other = &rec[am_at[k]];

                if (other[0] == tag && other[1] == value_len && memcmp(&other[2], &rec[i + 2u], value_len) == 0) {
                    return false;
                }
            }
            if (am_count == sizeof(am_at) / sizeof(am_at[0])) {
                return false;
            }
            am_at[am_count++] = i;
            conditions = 0u;
        } else {
            if (am_count == 0u) {
                return false;
            }
            if ((tag == 0xA0u || tag == 0xAFu) && conditions_in(&rec[i + 2u], value_len) < 2u) {
                return false;
            }
            conditions++;
        }
        i += 2u + value_len;
    }
    if (am_count > 0u && conditions == 0u) {
        return false;
    }
    for (; i < len; i++) {
        if (rec[i] != 0xFFu) {
            return false;
        }
    }
    return true;
}

/* UPDATE RECORD with P1, P2 and a data field of `len` bytes. */
static unsigned update_record(uint8_t p1, uint8_t p2, const uint8_t *data, size_t len)
{
    uint8_t apdu[5u + 255u];

    apdu[0] = 0x00u;
    apdu[1] = 0xDCu;
    apdu[2] = p1;
    apdu[3] = p2;
    apdu[4] = (uint8_t)len;
    memcpy(&apdu[5], data, len);
    return run(apdu, 5u + len);
}

/* UPDATE RECORD with a record of EF_LINEARFIXED of clause 6.7.6 that is one byte throughout. */
static unsigned update_key_lf_with(uint8_t p1, uint8_t p2, uint8_t byte)
{
    uint8_t data[KEY_LF_RECORD];

    memset(data, byte, sizeof(data));
    return update_record(p1, p2, data, sizeof(data));
}

/* True when the response data of the last command is `n` bytes, each `byte`. */
static bool data_all(uint8_t byte, size_t n)
{
    size_t i;

    if (out_len != n + 2u) {
        return false;
    }
    for (i = 0u; i < n; i++) {
        if (out[i] != byte) {
            return false;
        }
    }
    return true;
}

/*
 * The default conditions of TS 102 230-2 v17.5 clause 4.4.10: PIN and PIN2 enabled, three VERIFY
 * PIN and ten UNBLOCK PIN attempts. The image has PIN 1 disabled, so it is enabled here. ENABLE
 * PIN presents the value; the reset in step 1 of each procedure ends that verification.
 */
static void fresh_default(void)
{
    fresh();
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x01), 0x63C3);
    CHECK_EQ_U(RUN(0x00, 0x2C, 0x00, 0x01), 0x63CA);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(RUN(0x00, 0x20, 0x00, 0x81), 0x63C3);
    CHECK_EQ_U(RUN(0x00, 0x2C, 0x00, 0x81), 0x63CA);
}

/*
 * ---- clause 6.7.2.4: supported security features, test procedure 2 ----
 * Clause 6.7.2.1: the procedure is repeated for every application of the card.
 */
static void test_supported_features_2(void)
{
    static const char *const applications[] = { USIM, ISIM };
    size_t i;

    fresh_default();
    for (i = 0u; i < sizeof(applications) / sizeof(applications[0]); i++) {
        /* Step 1. */
        urdos_card_reset(&card);
        /* Step 2. */
        CHECK_EQ_U(select_aid(applications[i]), 0x9000);
        /* Step 3: '01' (PIN) and '81' (PIN2), which both applications here have. */
        CHECK(ps_lists(0x01u));
        CHECK(ps_lists(0x81u));
    }
}

/*
 * ---- clause 6.7.2.5: supported security features, test procedure 3 ----
 * Also test procedure 1 (clause 6.7.2.3) but for its first bullet, key reference '11': from
 * Rel-16 its NOTE lets RQ09_0100a apply, and the universal PIN is not in this build.
 */
static void test_supported_features_3(void)
{
    static const char *const applications[] = { USIM, ISIM };
    size_t i;

    fresh_default();
    for (i = 0u; i < sizeof(applications) / sizeof(applications[0]); i++) {
        /* Step 1. */
        urdos_card_reset(&card);
        /* Step 2. */
        CHECK_EQ_U(select_aid(applications[i]), 0x9000);
        /* Step 3: '01' (PIN Application 1), '81' (Second PIN Application 1) and the tag '8B'. */
        CHECK(ps_lists(0x01u));
        CHECK(ps_lists(0x81u));
        CHECK(fcp_has(0x8Bu));
    }
}

/*
 * ---- clause 6.7.3.3: security architecture, test procedure 1 ----
 * EF_TRANSPARENT is EF.IMSI of the USIM, READ and UPDATE with PIN 1 (clause 6.7.3.1 a)).
 */
static void test_security_architecture_1(void)
{
    const uint8_t *value = NULL;
    size_t len = 0u;
    unsigned arr_fid;
    unsigned rule;
    size_t record_len;
    unsigned records;
    unsigned r;

    fresh_default();
    /* Step 1. */
    urdos_card_reset(&card);
    /* Step 2. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    /* Step 3. */
    CHECK_EQ_U(select_fid(0x6F07u), 0x9000);
    /*
     * Step 4: this card gives the rule referenced to expanded format, '8B' with file identifier
     * and record number (TS 102 221 v18.4 Table 9.0c), and neither of the other two.
     */
    CHECK(!fcp_has(0x8Cu));
    CHECK(!fcp_has(0xABu));
    CHECK(fcp_object(0x8Bu, &value, &len));
    CHECK(len == 3u || (len >= 4u && len % 2u == 0u));
    CHECK_EQ_U(len, 3);
    if (len != 3u) {
        return;
    }
    arr_fid = ((unsigned)value[0] << 8) | value[1];
    rule = value[2];
    CHECK_EQ_U(arr_fid, 0x6F06);
    CHECK_EQ_U(rule, 2);
    /*
     * Step 5: for an EF, EF.ARR is looked for in the current DF first (TS 102 221 v18.4 clause
     * 9.2.7), the USIM; "This file is a linear fixed file".
     */
    CHECK_EQ_U(select_fid(arr_fid), 0x9000);
    CHECK(fcp_object(0x82u, &value, &len));
    CHECK(len == 5u && (value[0] & 0x07u) == 0x02u);
    if (len != 5u) {
        return;
    }
    record_len = ((size_t)value[2] << 8) | value[3];
    records = value[4];
    CHECK(records >= rule);
    CHECK(record_len > 0u && record_len < 256u);
    /* Steps 6 and 7, for every record. */
    for (r = 1u; r <= records; r++) {
        char read[32];

        snprintf(read, sizeof(read), "00 B2 %02X 04 %02X", r, (unsigned)(record_len & 0xFFu));
        CHECK_EQ_U(run_hex(read), 0x9000);
        CHECK(out_len == record_len + 2u && arr_record_well_formed(out, record_len));
        /* Step 4 too: the rule of EF.IMSI is stored there, so its record is not an unused one. */
        if (r == rule) {
            CHECK(out[0] != 0xFFu);
        }
    }
}

/* ---- clause 6.7.3.4: security architecture, test procedure 2 ---- */
static void test_security_architecture_2(void)
{
    uint8_t saved[64];
    uint8_t unused[64];
    const uint8_t *value = NULL;
    size_t len = 0u;
    unsigned arr_fid;
    uint8_t rule;
    size_t record_len;
    char read[32];

    fresh_default();
    /* Step 1. */
    urdos_card_reset(&card);
    /* Step 2. */
    CHECK_EQ_U(select_fid(0x2FE2u), 0x9000);
    /* Step 3: '8B' is there, so the steps that follow are carried out. */
    CHECK(fcp_object(0x8Bu, &value, &len));
    CHECK_EQ_U(len, 3);
    if (len != 3u) {
        return;
    }
    arr_fid = ((unsigned)value[0] << 8) | value[1];
    rule = value[2];
    CHECK_EQ_U(arr_fid, 0x2F06);
    CHECK_EQ_U(rule, 3);
    /* Step 4. */
    CHECK_EQ_U(select_fid(arr_fid), 0x9000);
    CHECK(fcp_object(0x82u, &value, &len) && len == 5u);
    if (len != 5u) {
        return;
    }
    record_len = ((size_t)value[2] << 8) | value[3];
    CHECK(record_len > 0u && record_len <= sizeof(saved));
    if (record_len == 0u || record_len > sizeof(saved)) {
        return;
    }
    /* Step 5: ADM1, which the rule of this EF.ARR (its record 2) asks for UPDATE. */
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    /* Step 6: READ always; DEACTIVATE and ACTIVATE with ADM1 (TS 102 221 v18.4 Table 13.3). */
    snprintf(read, sizeof(read), "00 B2 %02X 04 %02X", rule, (unsigned)record_len);
    CHECK_EQ_U(run_hex(read), 0x9000);
    CHECK(out_len == record_len + 2u);
    memcpy(saved, out, record_len);
    CHECK(data_is("8001019000 800118A40683010A950108 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));
    /* Step 7: the rule without its READ access condition, the five bytes '80 01 01 90 00' taken out. */
    memcpy(unused, &saved[5], record_len - 5u);
    memset(&unused[record_len - 5u], 0xFF, 5u);
    CHECK_EQ_U(update_record(rule, 0x04u, unused, record_len), 0x9000);
    /*
     * Steps 8 to 10: an operation no AM byte names is NEVer (TS 102 221 v18.4 clause 9.2.2), and
     * what is not granted is '69 82' (TS 102 221 v18.4 clause 9.2.0).
     */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 0A"), 0x6982);
    /* Steps 11 and 12. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2F06"), 0x9000);
    CHECK_EQ_U(update_record(rule, 0x04u, saved, record_len), 0x9000);
    /* Not a step of the procedure: the rule as it was reads EF.ICCID again. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 0A"), 0x9000);
    CHECK(data_is("98 88 02 21 43 65 87 09 21 F3"));
}

/*
 * ---- clause 6.7.5.5: PIN definitions, test procedure 3 ----
 * Step 4 repeats the procedure for the other ADF of the image.
 */
static void test_pin_definitions_3(void)
{
    static const char *const applications[] = { USIM, ISIM };
    const uint8_t *value = NULL;
    size_t len = 0u;
    size_t i;

    fresh_default();
    for (i = 0u; i < sizeof(applications) / sizeof(applications[0]); i++) {
        /* Step 1. */
        urdos_card_reset(&card);
        /* Step 2. */
        CHECK_EQ_U(select_aid(applications[i]), 0x9000);
        /* Step 3. */
        CHECK(ps_template(&value, &len));
        CHECK(!ps_lists(0x11u));
        CHECK(ps_lists(0x01u));
        CHECK(ps_lists(0x81u));
    }
}

/*
 * ---- clause 6.7.5.6: PIN definitions, test procedure 4 ----
 * Also test procedure 2 (clause 6.7.5.4) but for its first bullet, key reference '11': from
 * Rel-16 its NOTE lets RQ09_0402a apply, and the universal PIN is not in this build.
 */
static void test_pin_definitions_4(void)
{
    const uint8_t *value = NULL;
    size_t len = 0u;

    fresh_default();
    /* Step 1. */
    urdos_card_reset(&card);
    /* Step 2. */
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    /* Step 3. */
    CHECK(ps_template(&value, &len));
    CHECK(ps_lists(0x01u));
    CHECK(ps_lists(0x81u));
}

/*
 * ---- clause 6.7.6.4: PIN and key reference relationship, test procedure 2 ----
 * EF_LINEARFIXED stands where clause 6.7.6.1 a) puts EF.FDN (tree.key_lf, '6F44'): READ with PIN
 * ('01'), UPDATE with PIN2 ('81'), four records with the content of clause 6.7.6.2. Its records
 * are 14 bytes long, the length every READ RECORD and UPDATE RECORD here uses (clause 4.5.4).
 */
static void test_key_reference_2(void)
{
    const uint8_t *value = NULL;
    size_t len = 0u;

    fresh_default();
    /* Step 1. */
    urdos_card_reset(&card);
    /* Steps 2 and 3. */
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK(ps_template(&value, &len));
    CHECK(!ps_lists(0x11u));
    /* Steps 4 and 5. STATUS with P1 = '00' and P2 = '00', the FCP of the current directory. */
    CHECK_EQ_U(exchange("80 F2 00 00 00"), 0x9000);
    CHECK(ps_template(&value, &len));
    CHECK(!ps_lists(0x11u));
    /* Steps 6 and 7. */
    CHECK_EQ_U(select_fid(0x6F44u), 0x9000);
    CHECK(fcp_has(0x82u));
    CHECK(!fcp_has(0xC6u));
    /* Steps 8 and 9. */
    CHECK_EQ_U(run_hex("00 B2 01 04 0E"), 0x6982);
    /* Step 10. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    /*
     * Steps 11 and 12. The procedure does not say the mode. Step 16 updates the current record
     * and expects record 1 to change, and only this command can set the record pointer before
     * it: NEXT, which with no pointer reads the first record and sets the pointer to it
     * (TS 102 221 v18.4 clause 11.1.5.1).
     */
    CHECK_EQ_U(run_hex("00 B2 00 02 0E"), 0x9000);
    CHECK(data_is("A0A1A2B0B1B2A0A1A2A0 FFFFFFFF"));
    /* Steps 13 and 14. */
    CHECK_EQ_U(update_key_lf_with(0x00u, 0x04u, 0xC0u), 0x6982);
    /* Step 15. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    /* Steps 16 and 17. */
    CHECK_EQ_U(update_key_lf_with(0x00u, 0x04u, 0xC1u), 0x9000);
    /* Steps 18 and 19. */
    CHECK_EQ_U(run_hex("00 B2 01 04 0E"), 0x9000);
    CHECK(data_all(0xC1u, KEY_LF_RECORD));
    /* Step 20: the ten bytes the procedure gives, then the 'FF' of clause 6.7.6.2 to the record length. */
    {
        uint8_t first[KEY_LF_RECORD];

        CHECK_EQ_U(hex_bytes("A0A1A2B0B1B2A0A1A2A0 FFFFFFFF", first, sizeof(first)), KEY_LF_RECORD);
        CHECK_EQ_U(update_record(0x00u, 0x04u, first, sizeof(first)), 0x9000);
    }
    /* Not a step of the procedure: the record is as it was. */
    CHECK_EQ_U(run_hex("00 B2 01 04 0E"), 0x9000);
    CHECK(data_is("A0A1A2B0B1B2A0A1A2A0 FFFFFFFF"));
    /* Steps 21 to 24: the byte is the first of EF.ICCID. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x9000);
    CHECK(data_is("98"));
    /* Steps 25 and 26: the rule of EF.ICCID names no UPDATE, whatever PINs are verified. */
    CHECK_EQ_U(run_hex("00 D6 00 00 01 98"), 0x6982);
}

/*
 * ---- clause 6.7.6.5: PIN and key reference relationship, test procedure 3 ----
 * Also test procedure 1 (clause 6.7.6.3) up to its step 27, but for the usage qualifier '95' of
 * the universal PIN in its steps 3 and 5. EF_LINEARFIXED as in test procedure 2.
 */
static void test_key_reference_3(void)
{
    const uint8_t *value = NULL;
    size_t len = 0u;

    fresh_default();
    /* Step 1. */
    urdos_card_reset(&card);
    /* Steps 2 and 3. */
    CHECK_EQ_U(select_aid(USIM), 0x9000);
    CHECK(ps_template(&value, &len));
    /* Steps 4 and 5. */
    CHECK_EQ_U(exchange("80 F2 00 00 00"), 0x9000);
    CHECK(ps_template(&value, &len));
    /* Steps 6 and 7. */
    CHECK_EQ_U(select_fid(0x6F44u), 0x9000);
    CHECK(fcp_has(0x82u));
    CHECK(!fcp_has(0xC6u));
    /* Steps 8 and 9. */
    CHECK_EQ_U(run_hex("00 B2 01 04 0E"), 0x6982);
    /* Step 10. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    /*
     * Steps 11 and 12. Step 15 reads the first record with NEXT, so the record pointer is not
     * set before it: this read is ABSOLUTE, which leaves the pointer (TS 102 221 v18.4 clause
     * 11.1.5.1).
     */
    CHECK_EQ_U(run_hex("00 B2 01 04 0E"), 0x9000);
    CHECK(data_is("A0A1A2B0B1B2A0A1A2A0 FFFFFFFF"));
    /* Steps 13 and 14: PIN2 is not verified, and there is no current record yet either. */
    CHECK_EQ_U(update_key_lf_with(0x00u, 0x04u, 0xB0u), 0x6982);
    /* Steps 15 and 16: the refused update left the pointer unset (TS 102 221 v18.4 clause 11.1.6.1). */
    CHECK_EQ_U(run_hex("00 B2 00 02 0E"), 0x9000);
    CHECK(data_is("A0A1A2B0B1B2A0A1A2A0 FFFFFFFF"));
    /* Step 17. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    /* Steps 18 and 19. */
    CHECK_EQ_U(update_key_lf_with(0x00u, 0x04u, 0xB1u), 0x9000);
    /* Steps 20 and 21. */
    CHECK_EQ_U(run_hex("00 B2 01 04 0E"), 0x9000);
    CHECK(data_all(0xB1u, KEY_LF_RECORD));
    /* Steps 22 to 25. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x9000);
    CHECK(data_is("98"));
    /* Steps 26 and 27. */
    CHECK_EQ_U(run_hex("00 D6 00 00 01 98"), 0x6982);
}

/* ---- clause 6.8.2.3: mapping principles ---- */
static void test_mapping_principles(void)
{
    const uint8_t *value = NULL;
    size_t len = 0u;

    fresh();
    /* Step 1. */
    urdos_card_reset(&card);
    /*
     * Steps 2 and 3: case 4. Over T = 0 the Le of the C-APDU does not reach the card
     * (TS 102 221 v18.4 clause 7.3.1.1.4); the card answers '61 xx' and the GET RESPONSE that
     * follows ends with '90 00', the status of the R-APDU.
     */
    CHECK_EQ_U(exchange("00 A4 00 04 02 3F00 00"), 0x9000);
    CHECK_EQ_U(procedure_bytes & 0xFF00u, 0x6100);
    CHECK(fcp_object(0x83u, &value, &len) && len == 2u && value[0] == 0x3Fu && value[1] == 0x00u);
    /* The same command as its C-TPDU, without Le. */
    CHECK_EQ_U(exchange("00 A4 00 04 02 3F00"), 0x9000);
    CHECK_EQ_U(procedure_bytes & 0xFF00u, 0x6100);
    /* Steps 4 and 5: case 3, no data. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(out_len, 2);
    /*
     * Steps 6 and 7: case 2 with Le = '00'. The FCP is shorter than 256 bytes: '6C xx'
     * (TS 102 221 v18.4 clause 7.3.1.1.5.1, rule 1), the header again with P3 = 'xx', then the
     * data and '90 00'.
     */
    CHECK_EQ_U(exchange("80 F2 00 00 00"), 0x9000);
    CHECK_EQ_U(procedure_bytes & 0xFF00u, 0x6C00);
    CHECK(fcp_object(0x83u, &value, &len) && len == 2u && value[0] == 0x3Fu && value[1] == 0x00u);
    /*
     * Steps 8 and 9: case 1, as the C-APDU of four bytes (TS 102 221 v18.4 Table 10.2;
     * TS 102 221 v18.4 clause 11.1.2.2 lets the Le of STATUS be empty) and as the C-TPDU with
     * P3 = '00' (TS 102 221 v18.4 clause 7.3.1.1.1).
     */
    CHECK_EQ_U(run_hex("80 F2 00 0C"), 0x9000);
    CHECK_EQ_U(out_len, 2);
    CHECK_EQ_U(run_hex("80 F2 00 0C 00"), 0x9000);
    CHECK_EQ_U(out_len, 2);
}

/*
 * ---- clause 6.8.3.1.3: status conditions returned by the UICC ----
 * Clause 6.8.3.1.1: EF_TRANSPARENT is EF.IMSI (9 bytes); EF_LF_1 of the image ('6F0B', four
 * records of 20 bytes, READ with PIN 1) stands for EF_LINEARFIXED (EF.ECC of the USIM).
 */
static void test_status_conditions(void)
{
    fresh_default();
    /* Step 1. */
    urdos_card_reset(&card);
    /* Steps 2 and 3: PIN is key reference '01', which the MF lists. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    /* Step 4. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    /* Steps 5 and 6. */
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x6986);
    /*
     * Steps 7 to 9: offset 15 is past the end of a file of 9 bytes. '6B 00', wrong parameter(s)
     * P1-P2 (TS 102 221 v18.4 Table 10.11); the procedure also allows '6A 86'.
     */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 00 0F 01"), 0x6B00);
    /*
     * Steps 10 to 13: PREVIOUS with no record pointer reads the last record; NEXT from the last
     * record of a linear fixed EF reads nothing (TS 102 221 v18.4 clause 11.1.5.1).
     */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F0B"), 0x9000);
    CHECK_EQ_U(run_hex("00 B2 00 03 14"), 0x9000);
    CHECK(data_is("A0A1A2B0B1B2B0B1B2B0B1B2FFD0D1D2D3D4D5D6"));
    CHECK_EQ_U(run_hex("00 B2 00 02 14"), 0x6A83);
    /* Steps 14 and 15. */
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x6981);
    /*
     * Steps 16 and 17: a file identifier of one byte. '6A 87', Lc inconsistent with P1 to P2
     * (TS 102 221 v18.4 Table 10.14); the procedure also allows '67 00'.
     */
    CHECK_EQ_U(run_hex("00 A4 00 0C 01 6F"), 0x6A87);
    /* Steps 18 to 25: three false presentations, then the PIN is blocked. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " WRONG), 0x63C2);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " WRONG), 0x63C1);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " WRONG), 0x63C0);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " WRONG), 0x6983);
    /* Step 26: the UNBLOCK PIN and, as the new value, the PIN it had. */
    CHECK_EQ_U(run_hex("00 2C 00 01 10 " PUK1 PIN1), 0x9000);
    /*
     * Steps 27 and 28: P2 = '01' is no mode of TS 102 221 v18.4 Table 11.11. '6A 86', incorrect
     * parameters P1 to P2 (TS 102 221 v18.4 Table 10.14); the procedure also allows '6B 00'. The
     * refused SELECT of step 16 left EF_LF_1 the current EF.
     */
    CHECK_EQ_U(card.sel.ef, tree.lf);
    CHECK_EQ_U(run_hex("00 B2 01 01 14"), 0x6A86);
    /* Steps 29 and 30. */
    CHECK_EQ_U(run_hex("00 6F 00 00 00"), 0x6D00);
    /* Steps 31 and 32: no command to complete, so "technical problem" (TS 102 221 v18.4 clause 12.1.1.1). */
    CHECK_EQ_U(run_hex("00 C0 00 00 00"), 0x6F00);
    /* Steps 33 and 34: '3X' is no class of TS 102 221 v18.4 Tables 10.3 and 10.4a. */
    CHECK_EQ_U(run_hex("30 C0 00 00 00"), 0x6E00);
    /*
     * Steps 35 and 36: channel 1 is not open. '68 81', logical channel not supported
     * (TS 102 221 v18.4 Table 10.12); the procedure also allows '6E 00'.
     */
    CHECK_EQ_U(run_hex("81 F2 00 0C 00"), 0x6881);
    /*
     * Steps 37 and 38: secure messaging indicated in the class. '68 82', secure messaging not
     * supported (TS 102 221 v18.4 Table 10.12); the procedure also allows '6E 00'.
     */
    CHECK_EQ_U(run_hex("84 F2 00 00 02"), 0x6882);
    /* Step 39. */
    urdos_card_reset(&card);
    /* Steps 40 and 41. */
    CHECK_EQ_U(run_hex("00 A4 00 04 02 1234"), 0x6A82);
    /* Step 42. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 2FE2"), 0x9000);
    /* Steps 43 and 44. */
    CHECK_EQ_U(run_hex("00 D6 00 00 02 0000"), 0x6982);
}

/* The record checker of clause 6.7.3.3 on rules it has to refuse, so that its pass above means something. */
static void test_arr_record_checker(void)
{
    static const struct {
        const char *record;
        bool well_formed;
    } cases[] = {
        { "FFFFFFFF", true },
        { "8001019000 FFFF", true },
        { "800101 A010 A406830101950108 A40683010A950108 FF", true },
        { "8001019000 8001019700", false },        /* the same AM_DO twice */
        { "800101 FF 9000", false },               /* an AM_DO without a condition */
        { "9000 8001019000", false },              /* a condition before any AM_DO */
        { "800101 A008 A406830101950108 FF", false }, /* an OR template of one condition */
        { "800101 AF08 A406830101950108 FF", false }, /* an AND template of one condition */
        { "8001019000 FF00", false },              /* something after the padding */
        { "800101 A40683", false },                /* cut */
    };
    uint8_t rec[64];
    size_t i;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t n = hex_bytes(cases[i].record, rec, sizeof(rec));

        CHECK(arr_record_well_formed(rec, n) == cases[i].well_formed);
    }
}

void test_conf_security(void)
{
    test_arr_record_checker();
    test_supported_features_2();
    test_supported_features_3();
    test_security_architecture_1();
    test_security_architecture_2();
    test_pin_definitions_3();
    test_pin_definitions_4();
    test_key_reference_2();
    test_key_reference_3();
    test_mapping_principles();
    test_status_conditions();
}
