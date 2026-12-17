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
 * UrdOS tests: ETSI TS 103 481 v16.6 clause 6.4, Remote File Management, test cases 6.4.1.1 to 6.4.1.9 (UICC Shared File
 * System RFM, pages 68 to 74) and 6.4.2.1 to 6.4.2.9 (ADF RFM, pages 74 to 79), one function per case, each step with the
 * command bytes of Table C.1 (pages 119 and 120) and the expected additional response data of its page.
 *
 * How the cases run here:
 * - The card is the image TEST_IMAGE_RFM (tests/support.c) with the default conditions of clause 4.5.2 (page 27) set
 *   through the terminal's own commands and a reset after them (clause 4.4.1, page 25): PIN 1 enabled, three attempts,
 *   ten unblock attempts, value '31 31 31 31 FF FF FF FF'. The image itself has PIN 1 disabled with '30 30 30 30 FF FF FF
 *   FF'. Each case starts from a new image ("the file system and files content shall be restored", page 25).
 * - A script is the message of a secured packet handed to the receiver of the image's RFM instance, the call core/src/ota.c
 *   makes for a packet it has checked and deciphered (urdos_ota_receiver.process), with the room the Response Packet
 *   has under the SPI2 of the document's ENVELOPE (ROOM below). The secured packet itself (TS 102 225) and the ENVELOPE
 *   (SMS-PP DOWNLOAD) are not part of these tests: tests/test_ota.c and the secured cases of tests/test_rfm.c have them.
 * - All scripts are in the Compact Remote command structure (clause 4.4.1; TS 102 226 v19 clause 5.1.1), case 4 commands
 *   without their Le (note of Table C.1, page 121), and the answer is Table 5.1 of TS 102 226 v19 clause 5.1.2: the
 *   number of commands executed, the status bytes of the last one, its data.
 *
 * What is mapped from the document to the image, nothing else:
 * - TAR1 'B0 00 00' and TAR2 'B0 00 01' (Annex E.1 and E.2, page 126) are the image's 'B0 01 20' (the MF's instance) and
 *   'B0 01 40' (the USIM's), where the format is detected (TS 102 226 v19 clause 5.3) and a compact script is taken as one.
 * - The file identifiers are the image's: DFTEST '7F4A', EFTARU '6F03', EFTPRU '6FFA' (Annex B.1.5 suggests '6F 06', the
 *   EF.ARR's here), EFCY4R4b '6FFD', EFBER-TLV '6FFB' (B.1.7 suggests '6F 09'), DFTESTB '7F4B', EFTARUB '6F04'. EFCREATED
 *   has no identifier in the document; '6F09' here.
 * - The EF.ARR records of Annex B.1.1.2 and B.2.1.2 that CREATE FILE names: record 1 of '6F06' in DFTEST, record 10 of
 *   '6F06' in the ADF.
 * - The UNBLOCK PIN value '33 33 33 33 FF FF FF FF' (page 27) is the image's '31 31 31 31 31 31 31 31'.
 * - "ADF" and "ADF_1" are the USIM, A0 00 00 00 87 10 02 FF 49 FF 05 89.
 *
 * The files the cases of 6.4.2 name besides EFTARUB (EFTARU, EFCY4R4b, EFBER-TLV, EFTPRU) are the ones of Annex B.1 in
 * DFTEST under the MF: each of those steps says "SELECT by path from MF" (pages 74 to 77), Annex B.2 and Figure 4.3
 * (page 26) have only EFTARUB under the ADF, and the counts of those steps are one lower than in 6.4.1 (one SELECT in the
 * place of two). They are the access to the UICC Shared File System an ADF's instance may have (RQ04_0408, page 37).
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/ota.h"
#include "urdos/rfm.h"

void test_ts103481_64(void);

/* The image's instances (tests/support.h, TEST_IMAGE_RFM). */
static const uint8_t TAR_UICC[3] = { 0xB0u, 0x01u, 0x20u };
static const uint8_t TAR_ADF[3] = { 0xB0u, 0x01u, 0x40u };
static const uint8_t USIM_AID[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89 };

/*
 * The room of the additional response data, as answer_cap() of core/src/ota.c gives it for the SPI2 of the document's
 * ENVELOPE, '21' (Table C.1, page 119): a Proof of Receipt with no RC, CC or DS and not ciphered (TS 102 225 v19 clause
 * 5.1.1), sent using SMS-SUBMIT (TS 31.115 v19 clause 4.2, b6), so a Response Packet of URDOS_OTA_RESPONSE_MAX octets
 * less its 16 before the data. The acknowledgement's 128 octets would not hold the 123 of a file of Annex B read whole.
 */
#define ROOM ((uint16_t)URDOS_OTA_ANSWER_MAX)

static urdos_rfm_receiver receiver;
static uint8_t answer[URDOS_OTA_ANSWER_MAX];
static uint16_t answer_len;

/* What the card answered, in the run's output. */
static void show(const char *what)
{
    uint16_t i;

    printf("  %s: ", what);
    if (answer_len > sizeof(answer)) {
        printf("no answer (length %u)\n", (unsigned)answer_len);
        return;
    }
    for (i = 0u; i < answer_len; i++) {
        printf("%02X", answer[i]);
    }
    printf("\n");
}

/* The default conditions of clause 4.5.2 (page 27) on a new image, then a reset (clause 4.4.1, page 25). */
static void initial_conditions(void)
{
    fresh_with(TEST_IMAGE_RFM);
    /* ENABLE PIN with the image's value, CHANGE PIN to the document's default. */
    CHECK_EQ_U(run_hex("0028000108 30303030FFFFFFFF"), 0x9000u);
    CHECK_EQ_U(run_hex("0024000110 30303030FFFFFFFF 31313131FFFFFFFF"), 0x9000u);
    CHECK(power_cycle());
    /* Three attempts and ten unblock attempts remaining (TS 102 221 v18.4 clauses 11.1.9.1.2 and 11.1.13.1.2). */
    CHECK_EQ_U(run_hex("0020000100"), 0x63C3u);
    CHECK_EQ_U(run_hex("002C000100"), 0x63CAu);
}

/* The UICC Shared File System RFM application: the image's instance without an ADF. */
static void to_uicc_rfm(void)
{
    CHECK(urdos_rfm_receiver_find(card.fs, TAR_UICC, &receiver));
    CHECK_EQ_U(receiver.instance.adf_aid_len, 0u);
}

/* The ADF RFM application: the image's instance whose TAR is linked to the USIM's AID (RQ04_0410, page 37). */
static void to_adf_rfm(void)
{
    CHECK(urdos_rfm_receiver_find(card.fs, TAR_ADF, &receiver));
    CHECK(receiver.instance.adf_aid_len == sizeof(USIM_AID) && memcmp(receiver.instance.adf_aid, USIM_AID, sizeof(USIM_AID)) == 0);
}

/* One command session: the script, and the additional response data in answer. */
static void session(const char *hex)
{
    static uint8_t bytes[256];
    size_t n = hex_bytes(hex, bytes, sizeof(bytes));

    answer_len = 0xFFFFu;
    memset(answer, 0, sizeof(answer));
    /* As core/src/ota.c hands it over inside the ENVELOPE's transaction. */
    test_work_begins();
    receiver.base.process(&receiver.base, &card, bytes, (uint16_t)n, answer, ROOM, &answer_len);
    test_work_ends();
}

static bool answer_is(const char *hex)
{
    uint8_t want[URDOS_OTA_ANSWER_MAX];
    size_t n = hex_bytes(hex, want, sizeof(want));
    bool same = answer_len == n && memcmp(answer, want, n) == 0;

    if (!same) {
        show("the session answered");
    }
    return same;
}

/*
 * "or other error SW": the number of commands as the step gives it, no data, and a status word of TS 102 221 v18.4 clause
 * 10.2.1.4 (execution errors '64', '65'), 10.2.1.5 (checking errors '67' to '6B' and '6D' to '6F') or 10.2.1.6
 * (application errors '98'): not normal processing ('90', '91', '92'), postponed ('93'), a warning ('62', '63') or a
 * procedure byte ('61', '6C').
 */
static bool answer_is_error(uint8_t count)
{
    bool error = answer_len == 3u && answer[0] == count
                 && ((answer[1] >= 0x64u && answer[1] <= 0x6Fu && answer[1] != 0x6Cu && answer[1] != 0x66u) || answer[1] == 0x98u);

    if (!error) {
        show("the session answered");
    }
    return error;
}

/*
 * "'69 83' or any other security error SW" of a VERIFY PIN: the rows of TS 102 221 v18.4 Table 10.13 that are about the
 * security status and the PIN: '69 82' (security status not satisfied), '69 83' (authentication/PIN method blocked) and
 * '69 84' (referenced data invalidated), the last two the ones Table 10.16 gives VERIFY PIN.
 */
static bool answer_is_security_error(uint8_t count)
{
    bool error = answer_len == 3u && answer[0] == count && answer[1] == 0x69u
                 && (answer[2] == 0x82u || answer[2] == 0x83u || answer[2] == 0x84u);

    if (!error) {
        show("the session answered");
    }
    return error;
}

/* '<count> 90 00' and a transparent EF of Annex B read whole: `head`, then 'FF' to the end of its `size` octets. */
static bool answer_is_file(uint8_t count, const char *head, uint16_t size)
{
    uint8_t want[3u + 120u];
    size_t n;
    bool same;

    memset(want, 0xFF, sizeof(want));
    want[0] = count;
    want[1] = 0x90u;
    want[2] = 0x00u;
    n = hex_bytes(head, &want[3], sizeof(want) - 3u);
    same = size <= 120u && n <= size && answer_len == 3u + size && memcmp(answer, want, 3u + size) == 0;
    if (!same) {
        show("the session answered");
    }
    return same;
}

/* '<count> 90 00' and an FCP template ('62') of `len` octets that holds the data object `tag` with this value. */
static bool answer_is_fcp_with(uint8_t count, uint8_t len, uint8_t tag, const uint8_t *value, uint8_t value_len)
{
    const uint8_t *fcp = &answer[3];
    uint16_t at = 2u;
    uint16_t end;
    bool found = false;

    if (answer_len != 3u + len || len < 2u || answer[0] != count || answer[1] != 0x90u || answer[2] != 0x00u || fcp[0] != 0x62u) {
        show("the session answered");
        return false;
    }
    if (fcp[1] == 0x81u && len >= 3u) {
        at = 3u;
        end = (uint16_t)(3u + fcp[2]);
    } else {
        end = (uint16_t)(2u + fcp[1]);
    }
    if (fcp[1] > 0x81u || end != len) {
        show("the session answered");
        return false;
    }
    while (!found && at + 2u <= end && at + 2u + fcp[at + 1u] <= end) {
        found = fcp[at] == tag && fcp[at + 1u] == value_len && memcmp(&fcp[at + 2u], value, value_len) == 0;
        at = (uint16_t)(at + 2u + fcp[at + 1u]);
    }
    if (!found) {
        show("the session answered");
    }
    return found;
}

/* A step whose expected result is given to the octet. */
#define STEP(hex, want)                \
    do {                               \
        session(hex);                  \
        CHECK(answer_is(want));        \
    } while (0)
/* A step whose expected result is a count and "or other error SW": what the card answered goes to the output. */
#define STEP_ERROR(label, hex, count)          \
    do {                                       \
        session(hex);                          \
        CHECK(answer_is_error(count));         \
        show("TS 103 481 " label ", card");    \
    } while (0)

/* ---- 6.4.1 UICC Shared File System Remote File Management ---- */

/* 6.4.1.1 Test case 1: A command session with a single SELECT command. Check access to the file tree (pages 68, 69). */
static void case_6_4_1_1(void)
{
    static const uint8_t dir_fid[2] = { 0x2Fu, 0x00u };
    char script[64];
    uint8_t len;

    initial_conditions();
    to_uicc_rfm();
    /*
     * Step 1 (page 69): SELECT (return FCP template): EFDIR, GET RESPONSE; "'02 90 00' and FCP data containing TLV '83 02
     * 2F 00'". Table C.1 (pages 119, 120): '00 A4 00 04 02 e1 e2' and '00 C0 00 00 Len', "Len is the length of data
     * available": the '61 xx' of the SELECT alone says it (TS 102 226 v19 Table 5.1), in a session before the step.
     */
    session("00A40004022F00");
    CHECK(answer_len == 3u && answer[0] == 0x01u && answer[1] == 0x61u);
    len = answer[2];
    snprintf(script, sizeof(script), "00A40004022F00 00C00000%02X", len);
    session(script);
    CHECK(answer_is_fcp_with(0x02u, len, 0x83u, dir_fid, sizeof(dir_fid)));
    /* Step 2 (page 69): SELECT: DFTEST; '01 90 00'. */
    STEP("00A4000C027F4A", "01 9000");
    /* Step 3 (page 69): SELECT: DFTESTB; "'01 69 85' or other error SW". */
    STEP_ERROR("6.4.1.1 step 3", "00A4000C027F4B", 0x01u);
    /*
     * Step 4 (page 69): SELECT by DF name: ADF; "'01 69 85' or other error SW". P1 = '04' (RQ04_0201, page 36), no
     * response data requested as clause 4.3.2 has it for a SELECT (page 25), and with the FCP asked for.
     */
    STEP_ERROR("6.4.1.1 step 4", "00A4040C0C A0000000871002FF49FF0589", 0x01u);
    STEP_ERROR("6.4.1.1 step 4, P2 '04'", "00A404040C A0000000871002FF49FF0589", 0x01u);
    /* Step 5 (page 69): SELECT by File ID referencing: '7FFF'; "'01 69 85' or other error SW". */
    STEP_ERROR("6.4.1.1 step 5", "00A4000C027FFF", 0x01u);
    /* Step 6 (page 69): SELECT: DFTEST, SELECT: EFTARU; '02 90 00'. */
    STEP("00A4000C027F4A 00A4000C026F03", "02 9000");
}

/* 6.4.1.2 Test case 2: A command session with multiple commands (SELECT, UPDATE BINARY, READ BINARY) (pages 69, 70). */
static void case_6_4_1_2(void)
{
    initial_conditions();
    to_uicc_rfm();
    /* Step 1 (page 69): SELECT: DFTEST, SELECT: EFTARU, UPDATE BINARY with data '01 01 01'; '03 90 00'. */
    STEP("00A4000C027F4A 00A4000C026F03 00D6000003 010101", "03 9000");
    /*
     * Step 2 (page 70): SELECT: DFTEST, SELECT: EFTARU, READ BINARY with P3/Le = '00'; "'03 90 00' and contain all data of
     * EFTARU starting with '01 01 01' until the end of file": 120 octets, 'FF' in the image (Annex B.1.3, page 115).
     */
    session("00A4000C027F4A 00A4000C026F03 00B0000000");
    CHECK(answer_is_file(0x03u, "010101", 120u));
    /* Step 3 (page 70): READ BINARY with P3/Le = '00'; "'01 69 86' or other error SW". */
    STEP_ERROR("6.4.1.2 step 3", "00B0000000", 0x01u);
}

/*
 * 6.4.1.3 Test case 3: A command session with multiple commands (SEARCH RECORD, UPDATE RECORD, INCREASE, READ RECORD)
 * (pages 70, 71). EFCY4R4b: cyclic, 4 records of 4 octets (Annex B.1.8, page 116).
 */
static void case_6_4_1_3(void)
{
    initial_conditions();
    to_uicc_rfm();
    /*
     * Step 1 (page 70): SELECT: DFTEST, SELECT: EFCY4R4b, UPDATE RECORD with data '01 01 01 01' with P2 set to PREVIOUS
     * mode ('00 DC 00 03'); '03 90 00'.
     */
    STEP("00A4000C027F4A 00A4000C026FFD 00DC000304 01010101", "03 9000");
    /*
     * Step 2 (page 70): ..., SEARCH RECORD with data '01 01 01 01' ('00 A2 01 04'), GET RESPONSE; "'04 90 00' and contain
     * '01' data byte".
     */
    STEP("00A4000C027F4A 00A4000C026FFD 00A2010404 01010101 00C0000001", "04 9000 01");
    /*
     * Step 3 (page 70): ..., READ RECORD with P3/Le = '00' ('00 B2 01 04 00'); "'03 90 00' and contain '01 01 01 01' data
     * bytes".
     */
    STEP("00A4000C027F4A 00A4000C026FFD 00B2010400", "03 9000 01010101");
    /*
     * Step 4 (pages 70, 71): ..., INCREASE with data '01 01 01 01' ('80 32 00 00'), GET RESPONSE; "'04 90 00' and contain
     * '02 02 02 02 01 01 01 01' data bytes".
     */
    STEP("00A4000C027F4A 00A4000C026FFD 8032000004 01010101 00C0000008", "04 9000 02020202 01010101");
}

/* 6.4.1.4 Test case 4: A command session with multiple commands (SET DATA, RETRIEVE DATA) (page 71). */
static void case_6_4_1_4(void)
{
    initial_conditions();
    to_uicc_rfm();
    /* Step 1 (page 71): SELECT: DFTEST, SELECT: EFBER-TLV, SET DATA with '81 02 01 01' ('80 DB 00 80'); '03 90 00'. */
    STEP("00A4000C027F4A 00A4000C026FFB 80DB008004 81020101", "03 9000");
    /*
     * Step 2 (page 71): ..., RETRIEVE DATA Tag value '81', GET RESPONSE; "'04 90 00' and contain '81 02 01 01' data bytes".
     * Table C.1 leaves the P2 of '80 CB 00 P2 01 XX' open: '80', first block, current EF (TS 102 221 v18.4 Table 11.35).
     */
    STEP("00A4000C027F4A 00A4000C026FFB 80CB008001 81 00C0000004", "04 9000 81020101");
}

/* 6.4.1.5 Test case 5: A command session with multiple commands (ACTIVATE FILE, DEACTIVATE FILE) (page 71). */
static void case_6_4_1_5(void)
{
    initial_conditions();
    to_uicc_rfm();
    /* Step 1 (page 71): SELECT: DFTEST, SELECT: EFTARU, ACTIVATE FILE ('00 44 00 00 00'); '03 90 00'. */
    STEP("00A4000C027F4A 00A4000C026F03 0044000000", "03 9000");
    /* Step 2 (page 71): ..., DEACTIVATE FILE ('00 04 00 00 00'); '03 90 00'. */
    STEP("00A4000C027F4A 00A4000C026F03 0004000000", "03 9000");
    /* Step 3 (page 71): ..., READ BINARY ('00 B0 00 00 00'); "'03 69 85' or other error SW". */
    STEP_ERROR("6.4.1.5 step 3", "00A4000C027F4A 00A4000C026F03 00B0000000", 0x03u);
}

/* 6.4.1.6 Test case 6: A command session with multiple commands (VERIFY PIN, CHANGE PIN) (page 72). */
static void case_6_4_1_6(void)
{
    initial_conditions();
    to_uicc_rfm();
    /* Step 1 (page 72): VERIFY PIN with PIN = '31 31 31 31 FF FF FF FF' ('00 20 00 01 08'); '01 90 00'. */
    STEP("0020000108 31313131FFFFFFFF", "01 9000");
    /*
     * Step 2 (page 72): SELECT: DFTEST, SELECT: EFTPRU, VERIFY PIN, READ BINARY; "'04 90 00', and contain all data of
     * EFTPRU": 120 octets of 'FF' (Annex B.1.5, page 115).
     */
    session("00A4000C027F4A 00A4000C026FFA 0020000108 31313131FFFFFFFF 00B0000000");
    CHECK(answer_is_file(0x04u, "", 120u));
    /*
     * Step 3 (page 72): CHANGE PIN with data = '31 31 31 31 FF FF FF FF 32 32 32 32 FF FF FF FF' ('00 24 00 01 10'), VERIFY
     * PIN with PIN = '32 32 32 32 FF FF FF FF'; '02 90 00'.
     */
    STEP("0024000110 31313131FFFFFFFF 32323232FFFFFFFF 0020000108 32323232FFFFFFFF", "02 9000");
}

/* 6.4.1.7 Test case 7: A command session with multiple commands (DISABLE PIN, ENABLE PIN) (page 72). */
static void case_6_4_1_7(void)
{
    initial_conditions();
    to_uicc_rfm();
    /* Step 1 (page 72): DISABLE PIN with PIN = '31 31 31 31 FF FF FF FF' ('00 26 00 01 08'); '01 90 00'. */
    STEP("0026000108 31313131FFFFFFFF", "01 9000");
    /* Step 2 (page 72): VERIFY PIN; "'01 69 83' or any other security error SW". */
    session("0020000108 31313131FFFFFFFF");
    CHECK(answer_is_security_error(0x01u));
    show("TS 103 481 6.4.1.7 step 2, card");
    /* Step 3 (page 72): ENABLE PIN with PIN = '31 31 31 31 FF FF FF FF' ('00 28 00 01 08'); '01 90 00'. */
    STEP("0028000108 31313131FFFFFFFF", "01 9000");
    /* Step 4 (page 72): VERIFY PIN; '01 90 00'. */
    STEP("0020000108 31313131FFFFFFFF", "01 9000");
}

/* 6.4.1.8 Test case 8: A command session with multiple commands (UNBLOCK PIN) (page 73). */
static void case_6_4_1_8(void)
{
    initial_conditions();
    to_uicc_rfm();
    /* Steps 1 to 3 (page 73): VERIFY PIN with PIN = '30 30 30 30 FF FF FF FF'; '01 63 C2', '01 63 C1', '01 63 C0'. */
    STEP("0020000108 30303030FFFFFFFF", "01 63C2");
    STEP("0020000108 30303030FFFFFFFF", "01 63C1");
    STEP("0020000108 30303030FFFFFFFF", "01 63C0");
    /* Step 4 (page 73): the same; '01 69 83'. */
    STEP("0020000108 30303030FFFFFFFF", "01 6983");
    /*
     * Step 5 (page 73): UNBLOCK PIN with Data = '33 33 33 33 FF FF FF FF 34 34 34 34 FF FF FF FF' ('00 2C 00 01 10');
     * '01 90 00'. The UNBLOCK PIN value is the image's, '31 31 31 31 31 31 31 31'.
     */
    STEP("002C000110 3131313131313131 34343434FFFFFFFF", "01 9000");
    /* Step 6 (page 73): VERIFY PIN with PIN = '34 34 34 34 FF FF FF FF'; '01 90 00'. */
    STEP("0020000108 34343434FFFFFFFF", "01 9000");
}

/*
 * 6.4.1.9 Test case 9: A command session with multiple commands (CREATE FILE, RESIZE FILE, DELETE FILE) (pages 73, 74).
 * Table C.1 (page 120): CREATE FILE '0X E0 00 00 14 62 13 82 02 41 21 83 02 EF1 EF2 8A 01 05 8B 03 EFARR1 EFARR2 RR 80
 * 01 05'; its template '62 13' is 21 octets, so the Lc is '15' here (TS 102 222 v17.1 Table 2: "Length of the subsequent
 * data field"). RESIZE FILE '8X D4 00 00 09 62 07 83 02 EF1 EF2 80 01 03', DELETE FILE '0X E4 00 00 02 EF1 EF2'.
 */
static void case_6_4_1_9(void)
{
    initial_conditions();
    to_uicc_rfm();
    /* Step 1 (page 73): SELECT: DFTEST, CREATE FILE: EFCREATED; '02 90 00'. */
    STEP("00A4000C027F4A 00E0000015 6213 82024121 83026F09 8A0105 8B036F0601 800105", "02 9000");
    /* Step 2 (page 73): SELECT: DFTEST, SELECT: EFCREATED, READ BINARY; '03 90 00 FF FF FF FF FF'. */
    STEP("00A4000C027F4A 00A4000C026F09 00B0000000", "03 9000 FFFFFFFFFF");
    /* Step 3 (page 74): SELECT: DFTEST, RESIZE FILE: EFCREATED, SELECT: EFCREATED, READ BINARY; '04 90 00 FF FF FF'. */
    STEP("00A4000C027F4A 80D4000009 6207 83026F09 800103 00A4000C026F09 00B0000000", "04 9000 FFFFFF");
    /* Step 4 (page 74): SELECT: DFTEST, DELETE FILE: EFCREATED; '02 90 00'. */
    STEP("00A4000C027F4A 00E4000002 6F09", "02 9000");
    /* Step 5 (page 74): SELECT: DFTEST, SELECT: EFCREATED; '02 6A 82'. */
    STEP("00A4000C027F4A 00A4000C026F09", "02 6A82");
}

/* ---- 6.4.2 ADF Remote File Management ---- */

/* 6.4.2.1 Test case 1: A command session with a single SELECT command. Check access to the file tree (page 74). */
static void case_6_4_2_1(void)
{
    initial_conditions();
    to_adf_rfm();
    /* Step 1 (page 74): SELECT: DFTESTB, SELECT: EFTARUB; '02 90 00'. */
    STEP("00A4000C027F4B 00A4000C026F04", "02 9000");
    /* Step 2 (page 74): SELECT by path from MF: EFTARU ('00 A4 08 0C LC File_path', Table C.1); '01 90 00'. */
    STEP("00A4080C04 7F4A 6F03", "01 9000");
    /* Step 3 (page 74): SELECT by path from MF: implicit FID of the ADF ('7FFF'); '01 90 00'. */
    STEP("00A4080C02 7FFF", "01 9000");
    /* Step 4 (page 74): SELECT by path from MF: implicit FID of the ADF ('7FFF') || DFTESTB || EFTARUB; '01 90 00'. */
    STEP("00A4080C06 7FFF 7F4B 6F04", "01 9000");
}

/* 6.4.2.2 Test case 2: A command session with multiple commands (SELECT, UPDATE BINARY, READ BINARY) (pages 74, 75). */
static void case_6_4_2_2(void)
{
    initial_conditions();
    to_adf_rfm();
    /* Step 1 (page 75): SELECT: DFTESTB, SELECT: EFTARUB, UPDATE BINARY with data '01 01 01'; '03 90 00'. */
    STEP("00A4000C027F4B 00A4000C026F04 00D6000003 010101", "03 9000");
    /*
     * Step 2 (page 75): SELECT: DFTESTB, SELECT: EFTARUB, READ BINARY with P3/Le = '00'; "'03 90 00' and contain all data
     * of EFTARUB starting with '01 01 01' until the end of file": 120 octets, 'FF' in the image (Annex B.2.2, page 117).
     */
    session("00A4000C027F4B 00A4000C026F04 00B0000000");
    CHECK(answer_is_file(0x03u, "010101", 120u));
    /* Step 3 (page 75): READ BINARY with P3/Le = '00'; "'01 69 86' or other error SW". */
    STEP_ERROR("6.4.2.2 step 3", "00B0000000", 0x01u);
}

/*
 * 6.4.2.3 Test case 3: A command session with multiple commands (SEARCH RECORD, UPDATE RECORD, INCREASE, READ RECORD)
 * (page 75). EFCY4R4b by path from the MF: DFTEST || EFCY4R4b.
 */
static void case_6_4_2_3(void)
{
    initial_conditions();
    to_adf_rfm();
    /* Step 1 (page 75): SELECT by path from MF: EFCY4R4b, UPDATE RECORD with data '01 01 01 01', P2 PREVIOUS mode; '02 90 00'. */
    STEP("00A4080C04 7F4A 6FFD 00DC000304 01010101", "02 9000");
    /* Step 2 (page 75): ..., SEARCH RECORD with data '01 01 01 01', GET RESPONSE; "'03 90 00' and contain '01' data byte". */
    STEP("00A4080C04 7F4A 6FFD 00A2010404 01010101 00C0000001", "03 9000 01");
    /* Step 3 (page 75): ..., READ RECORD with P3/Le = '00'; "'02 90 00' and contain '01 01 01 01' data bytes". */
    STEP("00A4080C04 7F4A 6FFD 00B2010400", "02 9000 01010101");
    /*
     * Step 4 (page 75): ..., INCREASE with data '01 01 01 01', GET RESPONSE; "'03 90 00' and contain '02 02 02 02 01 01 01
     * 01' data bytes".
     */
    STEP("00A4080C04 7F4A 6FFD 8032000004 01010101 00C0000008", "03 9000 02020202 01010101");
}

/* 6.4.2.4 Test case 4: A command session with multiple commands (SET DATA, RETRIEVE DATA) (pages 75, 76). */
static void case_6_4_2_4(void)
{
    initial_conditions();
    to_adf_rfm();
    /* Step 1 (page 76): SELECT by path from MF: EFBER-TLV, SET DATA with '81 02 01 01'; '02 90 00'. */
    STEP("00A4080C04 7F4A 6FFB 80DB008004 81020101", "02 9000");
    /* Step 2 (page 76): ..., RETRIEVE DATA Tag value '81', GET RESPONSE; "'03 90 00' and contain '81 02 01 01' data bytes". */
    STEP("00A4080C04 7F4A 6FFB 80CB008001 81 00C0000004", "03 9000 81020101");
}

/* 6.4.2.5 Test case 5: A command session with multiple commands (ACTIVATE FILE, DEACTIVATE FILE) (page 76). */
static void case_6_4_2_5(void)
{
    initial_conditions();
    to_adf_rfm();
    /* Step 1 (page 76): SELECT: DFTESTB, SELECT: EFTARUB, ACTIVATE FILE; '03 90 00'. */
    STEP("00A4000C027F4B 00A4000C026F04 0044000000", "03 9000");
    /* Step 2 (page 76): ..., DEACTIVATE FILE; '03 90 00'. */
    STEP("00A4000C027F4B 00A4000C026F04 0004000000", "03 9000");
    /* Step 3 (page 76): ..., READ BINARY; "'03 69 85' or other error SW". */
    STEP_ERROR("6.4.2.5 step 3", "00A4000C027F4B 00A4000C026F04 00B0000000", 0x03u);
}

/* 6.4.2.6 Test case 6: A command session with multiple commands (VERIFY PIN, CHANGE PIN) (pages 76, 77). */
static void case_6_4_2_6(void)
{
    initial_conditions();
    to_adf_rfm();
    /* Step 1 (page 76): VERIFY PIN with PIN = '31 31 31 31 FF FF FF FF'; '01 90 00'. */
    STEP("0020000108 31313131FFFFFFFF", "01 9000");
    /* Step 2 (page 77): SELECT by path from MF: EFTPRU, VERIFY PIN, READ BINARY; "'03 90 00', and contain all data of EFTPRU". */
    session("00A4080C04 7F4A 6FFA 0020000108 31313131FFFFFFFF 00B0000000");
    CHECK(answer_is_file(0x03u, "", 120u));
    /* Step 3 (page 77): CHANGE PIN with data = old || '32 32 32 32 FF FF FF FF', VERIFY PIN with the new one; '02 90 00'. */
    STEP("0024000110 31313131FFFFFFFF 32323232FFFFFFFF 0020000108 32323232FFFFFFFF", "02 9000");
}

/* 6.4.2.7 Test case 7: A command session with multiple commands (DISABLE PIN, ENABLE PIN) (page 77). */
static void case_6_4_2_7(void)
{
    initial_conditions();
    to_adf_rfm();
    /* Step 1 (page 77): DISABLE PIN with PIN = '31 31 31 31 FF FF FF FF'; '01 90 00'. */
    STEP("0026000108 31313131FFFFFFFF", "01 9000");
    /* Step 2 (page 77): VERIFY PIN; "'01 69 83' or any other security error SW". */
    session("0020000108 31313131FFFFFFFF");
    CHECK(answer_is_security_error(0x01u));
    show("TS 103 481 6.4.2.7 step 2, card");
    /* Step 3 (page 77): ENABLE PIN with PIN = '31 31 31 31 FF FF FF FF'; '01 90 00'. */
    STEP("0028000108 31313131FFFFFFFF", "01 9000");
    /* Step 4 (page 77): VERIFY PIN; '01 90 00'. */
    STEP("0020000108 31313131FFFFFFFF", "01 9000");
}

/* 6.4.2.8 Test case 8: A command session with multiple commands (UNBLOCK PIN) (pages 77, 78). */
static void case_6_4_2_8(void)
{
    initial_conditions();
    to_adf_rfm();
    /* Steps 1 to 3 (pages 77, 78): VERIFY PIN with PIN = '30 30 30 30 FF FF FF FF'; '01 63 C2', '01 63 C1', '01 63 C0'. */
    STEP("0020000108 30303030FFFFFFFF", "01 63C2");
    STEP("0020000108 30303030FFFFFFFF", "01 63C1");
    STEP("0020000108 30303030FFFFFFFF", "01 63C0");
    /* Step 4 (page 78): the same; '01 69 83'. */
    STEP("0020000108 30303030FFFFFFFF", "01 6983");
    /*
     * Step 5 (page 78): UNBLOCK PIN with Data = '33 33 33 33 FF FF FF FF 34 34 34 34 FF FF FF FF'; '01 90 00'. The UNBLOCK
     * PIN value is the image's.
     */
    STEP("002C000110 3131313131313131 34343434FFFFFFFF", "01 9000");
    /* Step 6 (page 78): VERIFY PIN with PIN = '34 34 34 34 FF FF FF FF'; '01 90 00'. */
    STEP("0020000108 34343434FFFFFFFF", "01 9000");
}

/*
 * 6.4.2.9 Test case 9: A command session with multiple commands (CREATE FILE, RESIZE FILE, DELETE FILE) (pages 78, 79).
 * The commands of Table C.1 as in 6.4.1.9, the EF.ARR record the one of Annex B.2.1.2 (page 117).
 */
static void case_6_4_2_9(void)
{
    initial_conditions();
    to_adf_rfm();
    /* Step 1 (page 78): SELECT: DFTESTB, CREATE FILE: EFCREATED; '02 90 00'. */
    STEP("00A4000C027F4B 00E0000015 6213 82024121 83026F09 8A0105 8B036F060A 800105", "02 9000");
    /* Step 2 (page 78): SELECT: DFTESTB, SELECT: EFCREATED, READ BINARY; '03 90 00 FF FF FF FF FF'. */
    STEP("00A4000C027F4B 00A4000C026F09 00B0000000", "03 9000 FFFFFFFFFF");
    /* Step 3 (page 78): SELECT: DFTESTB, RESIZE FILE: EFCREATED, SELECT: EFCREATED, READ BINARY; '04 90 00 FF FF FF'. */
    STEP("00A4000C027F4B 80D4000009 6207 83026F09 800103 00A4000C026F09 00B0000000", "04 9000 FFFFFF");
    /* Step 4 (page 78): SELECT: DFTESTB, DELETE FILE: EFCREATED; '02 90 00'. */
    STEP("00A4000C027F4B 00E4000002 6F09", "02 9000");
    /* Step 5 (page 79): SELECT: DFTESTB, SELECT: EFCREATED; '02 6A 82'. */
    STEP("00A4000C027F4B 00A4000C026F09", "02 6A82");
}

void test_ts103481_64(void)
{
    case_6_4_1_1();
    case_6_4_1_2();
    case_6_4_1_3();
    case_6_4_1_4();
    case_6_4_1_5();
    case_6_4_1_6();
    case_6_4_1_7();
    case_6_4_1_8();
    case_6_4_1_9();
    case_6_4_2_1();
    case_6_4_2_2();
    case_6_4_2_3();
    case_6_4_2_4();
    case_6_4_2_5();
    case_6_4_2_6();
    case_6_4_2_7();
    case_6_4_2_8();
    case_6_4_2_9();
}
