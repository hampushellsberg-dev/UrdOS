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
 * UrdOS tests: ETSI TS 103 481 v16.6 clause 6.2.2, "Expanded Remote Application data format", test cases 6.2.2.1 to
 * 6.2.2.14 (pages 54 to 65), one function for each case, each step transcribed from its page.
 *
 * Where the octets come from. The test procedures name the content of each script, not its octets, and Annex D
 * ("Full command structure sample", page 125) is "FFS". So each script here is composed from the step's list with the
 * commands of Table C.1 (page 119) inside the structures of clause C.2.2 (pages 122 to 124); the expected Secured
 * Response Data is the page's own, octet for octet. Where the page leaves an octet open (the length of a template, the
 * data of an UPDATE BINARY) the comment of the step says what was taken.
 *
 * What is mapped to the card, and nothing else:
 *   - The Exercising RFM application is the image's RFM instance of the UICC shared file system at TAR3 'B0 01 20'
 *     (Annex E.1, page 126: expanded format or automatic detection), TEST_IMAGE_RFM of tests/support.c.
 *   - DFTEST is '7F4A' and EFTARU '6F03', the suggestions of Annex B.1.1.1 and B.1.3 (pages 114 and 115). EFTPRU is
 *     '6FFA' in the image: the suggestion of B.1.5, '6F06', is the identifier of DFTEST's EF.ARR there.
 *   - EF.RMA: the image's file has records of 32 octets with other commands than Annex B.3.1 has (page 118: 36 octets;
 *     DISPLAY TEXT "Toolkit Test 1", REFRESH of EF.ICCID, PLAY TONE "Dial Tone"), and tests/test_rfm.c rests on that
 *     content. Each case here starts by putting Annex B.3.1's file in its place (efrma_of_annex_b), its access rule
 *     left as the image has it: no step of clause 6.2.2 reaches the file by a command, the card reads it itself.
 *   - The command number of a proactive command is the card's (TS 102 223 v18.3 clause 6.5.1: "The UICC is responsible
 *     for assigning the command number"); every other octet of the command is held to Annex C, and the TERMINAL
 *     RESPONSE of Annex C goes back under the number the card gave.
 *
 * How a step is performed. "Send Command with Secured Data ... to the Exercising RFM application" is done as
 * tests/test_rfm.c's test_6419 does it: the script is handed to the instance as the message of a secured packet
 * (urdos_rfm_receiver_find, then its process callback, which core/src/ota.c calls for a Command Packet), and the
 * Secured Response Data is the additional response data it gives back. The secured packet and the SMS around a script
 * are not built here; tests/test_rfm.c has them for 6.2.2.1 (test_6221) and for 6.2.2.6 step 2 (test_actions). The room
 * of the answer is the one core/src/ota.c gives a packet whose SPI2 is '21', as Annex C has it for ENVELOPE_SMS_PP
 * (page 119: Proof of Receipt by SMS-SUBMIT, no checksum, not ciphered): URDOS_OTA_ANSWER_MAX. "On the UICC-Terminal
 * interface" is the terminal's side of the card: STATUS, FETCH, TERMINAL RESPONSE, SELECT and READ BINARY as commands.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "support.h"
#include "urdos/ota.h"
#include "urdos/rfm.h"

/* Table C.1 (page 119), each as a C-APDU TLV of clause C.2.2.1 (page 122: '22 LEN APDU'). */
#define C_SELECT_MF "2207 00A4000C023F00 "
#define C_SELECT_DFTEST "2207 00A4000C027F4A "
#define C_SELECT_EFTARU "2207 00A4000C026F03 "
#define C_SELECT_EFTPRU "2207 00A4000C026FFA "
#define C_READ_BINARY "2205 00B0000000 "
#define C_READ_RECORD "2205 00B2010400 "
#define C_THREE_SELECTS C_SELECT_MF C_SELECT_DFTEST C_SELECT_EFTARU
#define C_TO_EFTPRU C_SELECT_MF C_SELECT_DFTEST C_SELECT_EFTPRU

/*
 * The proactive commands of Table C.1 (page 119) without their 'D0' tag and length: the "set of COMPREHENSION-TLV data
 * objects constituting one of the allowed proactive commands" of clause C.2.2.2 (page 123). 26, 27 and 16 octets.
 */
#define SET_DISPLAY_TEXT "8103012180 82028102 8D0F04 546F6F6C6B69742054657374 2031 "
#define SET_PLAY_TONE "8103012000 82028103 8509 4469616C20546F6E65 8E0101 84020105 "
#define SET_REFRESH "8103010101 82028182 9205 013F002FE2 "
/* The same as the terminal fetches them, and the TERMINAL RESPONSEs of Table C.1. */
#define PROACTIVE_DISPLAY_TEXT "D01A " SET_DISPLAY_TEXT
#define PROACTIVE_PLAY_TONE "D01B " SET_PLAY_TONE
#define PROACTIVE_REFRESH "D010 " SET_REFRESH
#define RESPONSE_DISPLAY_TEXT "8103012180 82028281 830100"
#define RESPONSE_PLAY_TONE "8103012000 82028281 830100"
/*
 * Table C.1 has a row "TERMINAL RESPONSE: REFRESH" with nothing in it (page 119). Taken here: the form of the two rows
 * above it, command performed successfully.
 */
#define RESPONSE_REFRESH "8103010101 82028281 830100"

/* Clause C.2.2.2 and C.2.2.3 (pages 122 and 123): the action TLVs. */
#define IA_DISPLAY_TEXT "811A " SET_DISPLAY_TEXT
#define IA_PLAY_TONE "811B " SET_PLAY_TONE
#define IA_REFRESH "8110 " SET_REFRESH
#define IA_SESSION_INDICATION "810181 "
#define IA_EARLY_RESPONSE "810182 "
#define IA_RECORD_1 "810101 "
#define IA_RECORD_2 "810102 "
#define EA_DISPLAY_TEXT "821A " SET_DISPLAY_TEXT
#define EA_RECORD_3 "820103 "
#define EA_NO_ACTION "8200 "

#define FF10 "FFFFFFFFFFFFFFFFFFFF"
#define FF119 FF10 FF10 FF10 FF10 FF10 FF10 FF10 FF10 FF10 FF10 FF10 "FFFFFFFFFFFFFFFFFF"
#define FF120 FF119 "FF"

/* TAR3 of Annex E.1 (page 126). */
static const uint8_t TAR3[3] = { 0xB0u, 0x01u, 0x20u };

static urdos_rfm_receiver exercising;
static uint8_t answer[URDOS_OTA_ANSWER_MAX];
static uint16_t answer_len;

/* EFRMA as Annex B.3.1 has it (page 118): linear fixed, three records of 36 octets, in the place of the image's. */
static void efrma_of_annex_b(void)
{
    static const char *const records[3] = {
        /* 1st record: DISPLAY TEXT */
        "1A 81 03 01 21 80 82 02 81 02 8D 0F 04 54 6F 6F 6C 6B 69 74 20 54 65 73 74 20 31 FF FF FF FF FF FF FF FF FF",
        /* 2nd record: REFRESH */
        "10 81 03 01 01 01 82 02 81 82 92 05 01 3F 00 2F E2 FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF",
        /* 3rd record: PLAY TONE */
        "1B 81 03 01 20 00 82 02 81 03 85 09 44 69 61 6C 20 54 6F 6E 65 8E 01 01 84 02 01 05 FF FF FF FF FF FF FF FF",
    };
    urdos_node telecom = urdos_fs_child(card.fs, urdos_fs_mf(card.fs), 0x7F10u);
    urdos_node old = urdos_fs_child(card.fs, telecom, 0x6F53u);
    urdos_node rma = URDOS_NODE_NONE;
    urdos_file_info info;
    urdos_file_spec spec;
    uint8_t record[36];
    uint8_t n;

    CHECK(telecom != URDOS_NODE_NONE && old != URDOS_NODE_NONE);
    if (old == URDOS_NODE_NONE || !urdos_fs_info(card.fs, old, &info)) {
        CHECK(false);
        return;
    }
    CHECK_EQ_U(urdos_fs_delete(card.fs, old), URDOS_FS_OK);
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_EF_LINEAR_FIXED;
    spec.shareable = (info.flags & URDOS_FILE_SHAREABLE) != 0u;
    spec.fid = 0x6F53u;
    spec.parent = telecom;
    spec.sfi_mode = info.sfi_mode;
    spec.sfi = info.sfi;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = info.arr_fid;
    spec.arr_record = info.arr_record;
    spec.record_length = 36u;
    spec.record_count = 3u;
    spec.link = URDOS_NODE_NONE;
    CHECK_EQ_U(urdos_fs_create(card.fs, &spec, &rma), URDOS_FS_OK);
    for (n = 1u; n <= 3u; n++) {
        CHECK_EQ_U(hex_bytes(records[n - 1u], record, sizeof(record)), sizeof(record));
        CHECK(urdos_fs_write_record(card.fs, rma, n, record));
    }
}

/*
 * The initial conditions of a case: the file system of Annex B (clause 4.4.1, page 25), the UICC activated and reset,
 * and for the cases that say so the PROFILE DOWNLOAD procedure with the profile of Table C.1 (page 119): byte 1 bit 1
 * Profile Download, byte 3 bit 1 DISPLAY TEXT, bit 5 PLAY TONE and bit 8 REFRESH, byte 4 bit 6 SET UP MENU, and no
 * other facility.
 */
static void initial_conditions(bool profile_download)
{
    fresh_with(TEST_IMAGE_RFM);
    efrma_of_annex_b();
    /* The card issues what a script asks for: read here, never set. */
    CHECK_EQ_U(urdos_rfm_actions_issued, URDOS_RFM_ISSUE_ALL);
    if (profile_download) {
        CHECK_EQ_U(run_hex("8010000004 01009120"), 0x9000u);
    }
    memset(&exercising, 0, sizeof(exercising));
    CHECK(urdos_rfm_receiver_find(card.fs, TAR3, &exercising));
}

/*
 * "Send Command with Secured Data": the script as the message of a Command Packet to the Exercising RFM application.
 * A packet reaches the application only while nothing of an earlier one waits for the terminal (core/src/ota.c answers
 * the ENVELOPE '93 00' until then), so that is held first. Of a template in definite coding the length octet is held
 * to what follows it, of one in indefinite coding its end of contents: the scripts here are composed by hand.
 */
static void send(const char *hex)
{
    static uint8_t bytes[300];
    size_t n = hex_bytes(hex, bytes, sizeof(bytes));

    CHECK(n >= 2u && n < sizeof(bytes));
    if (n >= 2u && bytes[0] == 0xAAu) {
        CHECK_EQ_U(bytes[1], n - 2u);
    } else if (n >= 4u) {
        CHECK(bytes[0] == 0xAEu && bytes[1] == 0x80u && bytes[n - 2u] == 0x00u && bytes[n - 1u] == 0x00u);
    }
    CHECK(card.ota.owed_head >= card.ota.owed_count && !card.ota.submit_owed);
    answer_len = 0xFFFFu;
    /* As core/src/ota.c hands it over inside the ENVELOPE's transaction. */
    test_work_begins();
    exercising.base.process(&exercising.base, &card, bytes, (uint16_t)n, answer, sizeof(answer), &answer_len);
    test_work_ends();
}

static unsigned digit_of(char c)
{
    return (c >= 'A') ? (unsigned)(c - 'A' + 10) : (unsigned)(c - '0');
}

/* The Secured Response Data against the page's: hex digits, spaces ignored, 'X' for any digit (the page's '6X XX'). */
static bool answer_is(const char *pattern)
{
    uint16_t at = 0u;
    bool low = false;

    for (; *pattern != '\0'; pattern++) {
        unsigned got;

        if (*pattern == ' ') {
            continue;
        }
        if (at >= answer_len || at >= sizeof(answer)) {
            return false;
        }
        got = low ? (answer[at] & 0x0Fu) : (unsigned)(answer[at] >> 4);
        if (*pattern != 'X' && got != digit_of(*pattern)) {
            return false;
        }
        if (low) {
            at++;
        }
        low = !low;
    }
    return !low && at == answer_len;
}

static void show_answer(void)
{
    uint16_t i;

    printf("  the Secured Response Data was ");
    for (i = 0u; i < answer_len && i < sizeof(answer); i++) {
        printf("%02X", answer[i]);
    }
    printf(" (%u octets)\n", (unsigned)answer_len);
}

#define RETURNED(pattern)                \
    do {                                 \
        if (!answer_is(pattern)) {       \
            show_answer();               \
        }                                \
        CHECK(answer_is(pattern));       \
    } while (0)
/* "where NN can be '02' or '03'". */
#define RETURNED_EITHER(one, other)                       \
    do {                                                  \
        if (!answer_is(one) && !answer_is(other)) {       \
            show_answer();                                \
        }                                                 \
        CHECK(answer_is(one) || answer_is(other));        \
    } while (0)

/* The terminal's next command after the packet: a STATUS, whose status word says whether a proactive command waits. */
static unsigned status(void)
{
    return run_hex("80F2000C00");
}

/*
 * The command a status word announced ('91 xx'): FETCH it and hold every octet to Table C.1's command but the command
 * number, which is the card's ('01' to 'FE', TS 102 223 v18.3 clause 6.5.1). The number, 0 when it is another command.
 */
static uint8_t fetched(unsigned sw, const char *command)
{
    uint8_t want[URDOS_PROACTIVE_MAX];
    size_t n = hex_bytes(command, want, sizeof(want));
    char fetch[16];
    bool same;
    size_t i;

    if ((sw & 0xFF00u) != 0x9100u || (sw & 0xFFu) != n) {
        printf("  no command of %u octets is announced: %04X\n", (unsigned)n, sw);
        return 0u;
    }
    (void)snprintf(fetch, sizeof(fetch), "80120000%02X", sw & 0xFFu);
    if (run_hex(fetch) != 0x9000u || out_len != n + 2u) {
        printf("  FETCH gave %u octets\n", (unsigned)out_len);
        return 0u;
    }
    same = out[4] >= 0x01u && out[4] <= 0xFEu;
    for (i = 0u; i < n; i++) {
        same = same && (i == 4u || out[i] == want[i]);
    }
    if (!same) {
        printf("  fetched ");
        for (i = 0u; i < n; i++) {
            printf("%02X", out[i]);
        }
        printf("\n");
        return 0u;
    }
    return out[4];
}

/* The TERMINAL RESPONSE of Table C.1 under the command number the card gave; its status word. */
static unsigned responded(uint8_t number, const char *response)
{
    uint8_t apdu[5u + 32u] = { 0x80u, 0x14u, 0x00u, 0x00u, 0x00u };
    size_t n = hex_bytes(response, &apdu[5], 32u);

    apdu[4] = (uint8_t)n;
    apdu[7] = number;
    return run(apdu, 5u + n);
}

/* "The proactive session is performed successfully": fetched and answered. The status word after it, 0 when it is not. */
static unsigned performed(unsigned sw, const char *command, const char *response)
{
    uint8_t number = fetched(sw, command);

    return (number == 0u) ? 0u : responded(number, response);
}

/* Nothing (more) is asked of the terminal: the status after a proactive session, and the next STATUS, are '90 00'. */
static bool none_after(unsigned sw)
{
    return sw == 0x9000u && status() == 0x9000u && card.proactive.state == URDOS_PROACTIVE_IDLE && card.ota.owed_count == 0u;
}

/* "On the UICC-Terminal interface: read the content of EFTARU": true when it is `hex`, 120 octets. */
static bool terminal_reads_eftaru(const char *hex)
{
    return run_hex("00A4000C023F00") == 0x9000u && run_hex("00A4000C027F4A") == 0x9000u && run_hex("00A4000C026F03") == 0x9000u
           && run_hex("00B0000078") == 0x9000u && data_is(hex);
}

/* ---- 6.2.2.1 Test case 1: A command session with C-APDU TLV Structure with definite length coding (page 55) ---- */

static void case_6_2_2_1(void)
{
    /* 6.2.2.1.1: none. */
    initial_conditions(false);
    /* Step 1 (page 55): SELECT MF, SELECT DFTEST; 'AB 07 80 01 02 23 02 90 00'. */
    send("AA12 " C_SELECT_MF C_SELECT_DFTEST);
    RETURNED("AB07 800102 2302 9000");
    /* Step 2 (page 55): and SELECT EFTARU, READ BINARY with Le '00'; 'AB 7F 80 01 04 23 LEN [Data 90 00]', Data 120 octets of 'FF'. */
    send("AA22 " C_THREE_SELECTS C_READ_BINARY);
    RETURNED("AB7F 800104 237A " FF120 " 9000");
    /* Step 3 (page 55): UPDATE BINARY (empty Le field) in place of the READ; Table C.1's form with the data '01 02 03' taken here. */
    send("AA25 " C_THREE_SELECTS "2208 00D6000003 010203");
    RETURNED("AB07 800104 2302 9000");
}

/* ---- 6.2.2.2 Test case 2: ... definite length coding - Bad Format (pages 56 and 57) ---- */

static void case_6_2_2_2(void)
{
    initial_conditions(false);
    /* Step 1 (page 56): READ BINARY with wrong C-APDU Tag, '23 05 00 B0 00 00 00'; 'AB 06 80 01 04 90 01 01'. */
    send("AA22 " C_THREE_SELECTS "2305 00B0000000");
    RETURNED("AB06 800104 900101");
    /* Step 2 (page 56): READ BINARY with wrong C-APDU length, '22 0F 00 B0 00 00 00'; 'AB 06 80 01 04 90 01 02'. */
    send("AA22 " C_THREE_SELECTS "220F 00B0000000");
    RETURNED("AB06 800104 900102");
    /* Step 3 (page 57): READ BINARY with no length in the C-APDU structure, '22 00 B0 00 00 00'; 'AB 06 80 01 04 90 01 NN', NN '02' or '03'. */
    send("AA21 " C_THREE_SELECTS "2200 B0000000");
    RETURNED_EITHER("AB06 800104 900102", "AB06 800104 900103");
}

/* ---- 6.2.2.3 Test case 3: A command session with C-APDU TLV Structure with indefinite length coding (pages 57 and 58) ---- */

static void case_6_2_2_3(void)
{
    initial_conditions(false);
    /* Step 1 (page 57): SELECT MF, SELECT DFTEST; 'AF 80 23 02 90 00 23 02 90 00 00 00'. */
    send("AE80 " C_SELECT_MF C_SELECT_DFTEST "0000");
    RETURNED("AF80 23029000 23029000 0000");
    /* Step 2 (page 58): and SELECT EFTARU, UPDATE BINARY with offset 0 and command data '00'; four R-APDUs of '90 00'. */
    send("AE80 " C_THREE_SELECTS "2206 00D6000001 00 0000");
    RETURNED("AF80 23029000 23029000 23029000 23029000 0000");
    /* Step 3 (page 58): READ BINARY with Le '00' in its place; the fourth R-APDU '23 LEN [Data 90 00]', Data '00 FF FF ... FF' (120 octets). */
    send("AE80 " C_THREE_SELECTS C_READ_BINARY "0000");
    RETURNED("AF80 23029000 23029000 23029000 237A 00" FF119 " 9000 0000");
}

/* ---- 6.2.2.4 Test case 4: ... indefinite length coding - Bad Format (pages 58 and 59) ---- */

static void case_6_2_2_4(void)
{
    initial_conditions(false);
    /* Step 1 (page 58): READ BINARY with wrong C-APDU coded as '23 05 00 B0 00 00 00'; three R-APDUs, '90 01 01'. */
    send("AE80 " C_THREE_SELECTS "2305 00B0000000 0000");
    RETURNED("AF80 23029000 23029000 23029000 900101 0000");
    /* Step 2 (page 59): READ BINARY with wrong C-APDU length, '22 0F 00 B0 00 00 00'; '90 01 02'. */
    send("AE80 " C_THREE_SELECTS "220F 00B0000000 0000");
    RETURNED("AF80 23029000 23029000 23029000 900102 0000");
    /* Step 3 (page 59): READ BINARY with no length in the C-APDU structure, '22 00 B0 00 00 00'; '90 01 NN', NN '02' or '03'. */
    send("AE80 " C_THREE_SELECTS "2200 B0000000 0000");
    RETURNED_EITHER("AF80 23029000 23029000 23029000 900102 0000", "AF80 23029000 23029000 23029000 900103 0000");
}

/* ---- 6.2.2.5 Test case 5: ... Immediate Action TLV Structure with definite length coding - Normal Format (pages 59 and 60) ---- */

static void case_6_2_2_5(void)
{
    /* 6.2.2.5.1: the terminal has been powered on and has performed the PROFILE DOWNLOAD procedure. */
    initial_conditions(true);
    /* Step 1 (page 59): Immediate Action TLV, normal format, DISPLAY TEXT; C-APDU TLV, SELECT MF. 'AB 07 80 01 02 23 02 90 00'. */
    send("AA25 " IA_DISPLAY_TEXT C_SELECT_MF);
    RETURNED("AB07 800102 2302 9000");
    /* "The proactive session is performed successfully for DISPLAY TEXT." */
    CHECK(none_after(performed(status(), PROACTIVE_DISPLAY_TEXT, RESPONSE_DISPLAY_TEXT)));
    /* Step 2 (page 60): the same with PLAY TONE. */
    send("AA26 " IA_PLAY_TONE C_SELECT_MF);
    RETURNED("AB07 800102 2302 9000");
    CHECK(none_after(performed(status(), PROACTIVE_PLAY_TONE, RESPONSE_PLAY_TONE)));
    /* Step 3 (page 60): the same with REFRESH. */
    send("AA1B " IA_REFRESH C_SELECT_MF);
    RETURNED("AB07 800102 2302 9000");
    CHECK(none_after(performed(status(), PROACTIVE_REFRESH, RESPONSE_REFRESH)));
}

/* ---- 6.2.2.6 Test case 6: ... definite length coding - Referenced Format (pages 60 and 61) ---- */

static void case_6_2_2_6(void)
{
    unsigned sw;

    initial_conditions(true);
    /*
     * Step 1 (page 60): Immediate Action TLV, referenced format, proactive session indication ('81'); Immediate Action
     * TLV, normal format, DISPLAY TEXT; C-APDU TLV, SELECT MF. 'AB 07 80 01 03 23 02 90 00', DISPLAY TEXT performed.
     */
    send("AA28 " IA_SESSION_INDICATION IA_DISPLAY_TEXT C_SELECT_MF);
    RETURNED("AB07 800103 2302 9000");
    CHECK(none_after(performed(status(), PROACTIVE_DISPLAY_TEXT, RESPONSE_DISPLAY_TEXT)));
    /*
     * Step 2 (page 61): SELECT MF; PLAY TONE; early response ('82'); SELECT DFTEST; SELECT EFTARU; UPDATE BINARY with
     * data '01'; DISPLAY TEXT; the second record of EFRMA (REFRESH). PLAY TONE is performed, 'AB 07 80 01 03 23 02 90
     * 00' is returned, DISPLAY TEXT and REFRESH are performed, in the page's order.
     */
    send("AA62 " C_SELECT_MF IA_PLAY_TONE IA_EARLY_RESPONSE C_SELECT_DFTEST C_SELECT_EFTARU "2206 00D6000001 01 " IA_DISPLAY_TEXT IA_RECORD_2);
    RETURNED("AB07 800103 2302 9000");
    /*
     * The place of the response among the commands the script left for the terminal: after the first, PLAY TONE, where
     * the page has it. This reads the card's own mark for its Proof of Receipt (core/src/ota.c); the SEND SHORT MESSAGE
     * that carries the response at that place needs the secured packet, which tests/test_rfm.c's test_actions sends.
     */
    CHECK_EQ_U(card.ota.submit_at, 1u);
    sw = performed(status(), PROACTIVE_PLAY_TONE, RESPONSE_PLAY_TONE);
    sw = performed(sw, PROACTIVE_DISPLAY_TEXT, RESPONSE_DISPLAY_TEXT);
    CHECK(none_after(performed(sw, PROACTIVE_REFRESH, RESPONSE_REFRESH)));
    /* Step 3 (page 61): on the UICC-Terminal interface, the content of EFTARU is '01 FF ... FF' (120 octets). */
    CHECK(terminal_reads_eftaru("01" FF119));
    /*
     * Step 4 (page 61): the first record of EFRMA (DISPLAY TEXT); SELECT MF; the second record (REFRESH).
     * 'AB 07 80 01 03 23 02 90 00', both performed.
     */
    send("AA0F " IA_RECORD_1 C_SELECT_MF IA_RECORD_2);
    RETURNED("AB07 800103 2302 9000");
    sw = performed(status(), PROACTIVE_DISPLAY_TEXT, RESPONSE_DISPLAY_TEXT);
    CHECK(none_after(performed(sw, PROACTIVE_REFRESH, RESPONSE_REFRESH)));
}

/* ---- 6.2.2.7 Test case 7: ... definite length coding - Immediate Action Error (page 61) ---- */

/*
 * The page's one step sends the proactive session indication and a C-APDU, and expects the "suspension error" of
 * RQ02_0812a, which is conditional: "a proactive session is ongoing and the UICC is unable to suspend script processing"
 * (page 33; TS 102 226 v19 clause 5.2.2, Table 5.13). The page sets up no proactive session, and 6.2.2.6 step 1 starts
 * with the same TLV under the same initial conditions and expects the script to run. So a session is made to be ongoing
 * here before the step, the one thing added to the page: the script of 6.2.2.5 step 1 is sent, and its DISPLAY TEXT is
 * left with the terminal, once announced and not fetched, once fetched and not answered. The C-APDU, which the page
 * does not name, is SELECT MF.
 */
static void case_6_2_2_7(void)
{
    unsigned sw;
    uint8_t number;

    initial_conditions(true);
    send("AA25 " IA_DISPLAY_TEXT C_SELECT_MF);
    RETURNED("AB07 800102 2302 9000");
    sw = status();
    CHECK_EQ_U(sw, 0x911Cu);
    /* Step 1 (page 61), a command announced: 'AB 06 80 01 01 81 01 01'. */
    send("AA0C " IA_SESSION_INDICATION C_SELECT_MF);
    RETURNED("AB06 800101 810101");
    /* "The proactive session is not performed": after the one that was ongoing, nothing is asked of the terminal. */
    CHECK(none_after(performed(sw, PROACTIVE_DISPLAY_TEXT, RESPONSE_DISPLAY_TEXT)));

    /* Step 1 again, the command fetched and the terminal at work on it. */
    send("AA25 " IA_DISPLAY_TEXT C_SELECT_MF);
    RETURNED("AB07 800102 2302 9000");
    number = fetched(status(), PROACTIVE_DISPLAY_TEXT);
    CHECK(number != 0u);
    send("AA0C " IA_SESSION_INDICATION C_SELECT_MF);
    RETURNED("AB06 800101 810101");
    CHECK(none_after(responded(number, RESPONSE_DISPLAY_TEXT)));

    /*
     * Not a step of the page: with no proactive session ongoing the indication has no effect (TS 102 226 v19 clause
     * 5.2.1.2 suspends "if a proactive session is ongoing"), as 6.2.2.6 step 1 has it.
     */
    send("AA0C " IA_SESSION_INDICATION C_SELECT_MF);
    RETURNED("AB07 800102 2302 9000");
    CHECK(none_after(status()));
}

/* ---- 6.2.2.8 Test case 8: ... Immediate Action TLV Structure with indefinite length coding - Normal Format (page 62) ---- */

static void case_6_2_2_8(void)
{
    initial_conditions(true);
    /* Step 1 (page 62): Immediate Action TLV, normal format, DISPLAY TEXT; C-APDU TLV, SELECT MF. 'AF 80 23 02 90 00 00 00'. */
    send("AE80 " IA_DISPLAY_TEXT C_SELECT_MF "0000");
    RETURNED("AF80 23029000 0000");
    CHECK(none_after(performed(status(), PROACTIVE_DISPLAY_TEXT, RESPONSE_DISPLAY_TEXT)));
    /* Step 2 (page 62): the same with PLAY TONE. */
    send("AE80 " IA_PLAY_TONE C_SELECT_MF "0000");
    RETURNED("AF80 23029000 0000");
    CHECK(none_after(performed(status(), PROACTIVE_PLAY_TONE, RESPONSE_PLAY_TONE)));
    /* Step 3 (page 62): the same with REFRESH. */
    send("AE80 " IA_REFRESH C_SELECT_MF "0000");
    RETURNED("AF80 23029000 0000");
    CHECK(none_after(performed(status(), PROACTIVE_REFRESH, RESPONSE_REFRESH)));
}

/* ---- 6.2.2.9 Test case 9: ... indefinite length coding - Referenced Format (pages 62 and 63) ---- */

static void case_6_2_2_9(void)
{
    unsigned sw;

    initial_conditions(true);
    /* Step 1 (page 62): proactive session indication ('81'); DISPLAY TEXT; SELECT MF. 'AF 80 23 02 90 00 00 00', DISPLAY TEXT performed. */
    send("AE80 " IA_SESSION_INDICATION IA_DISPLAY_TEXT C_SELECT_MF "0000");
    RETURNED("AF80 23029000 0000");
    CHECK(none_after(performed(status(), PROACTIVE_DISPLAY_TEXT, RESPONSE_DISPLAY_TEXT)));
    /*
     * Step 2 (page 63): SELECT MF; PLAY TONE; early response ('82'); SELECT DFTEST; SELECT EFTARU; UPDATE BINARY with
     * data '01'; DISPLAY TEXT; the second record of EFRMA (REFRESH). PLAY TONE is performed, 'AF 80 23 02 90 00 00 00'
     * is returned, DISPLAY TEXT and REFRESH are performed.
     */
    send("AE80 " C_SELECT_MF IA_PLAY_TONE IA_EARLY_RESPONSE C_SELECT_DFTEST C_SELECT_EFTARU "2206 00D6000001 01 " IA_DISPLAY_TEXT IA_RECORD_2 "0000");
    RETURNED("AF80 23029000 0000");
    /*
     * The place of the response among the commands the script left for the terminal: after the first, PLAY TONE, where
     * the page has it. This reads the card's own mark for its Proof of Receipt (core/src/ota.c); the SEND SHORT MESSAGE
     * that carries the response at that place needs the secured packet, which tests/test_rfm.c's test_actions sends.
     */
    CHECK_EQ_U(card.ota.submit_at, 1u);
    sw = performed(status(), PROACTIVE_PLAY_TONE, RESPONSE_PLAY_TONE);
    sw = performed(sw, PROACTIVE_DISPLAY_TEXT, RESPONSE_DISPLAY_TEXT);
    CHECK(none_after(performed(sw, PROACTIVE_REFRESH, RESPONSE_REFRESH)));
    /* Step 3 (page 63): on the UICC-Terminal interface, the content of EFTARU is '01 FF ... FF' (120 octets). */
    CHECK(terminal_reads_eftaru("01" FF119));
    /* Step 4 (page 63): the first record of EFRMA (DISPLAY TEXT); SELECT MF; the second record (REFRESH). 'AF 80 23 02 90 00 00 00'. */
    send("AE80 " IA_RECORD_1 C_SELECT_MF IA_RECORD_2 "0000");
    RETURNED("AF80 23029000 0000");
    sw = performed(status(), PROACTIVE_DISPLAY_TEXT, RESPONSE_DISPLAY_TEXT);
    CHECK(none_after(performed(sw, PROACTIVE_REFRESH, RESPONSE_REFRESH)));
}

/* ---- 6.2.2.10 Test case 10: ... indefinite length coding - Immediate Action Error (page 63) ---- */

/* As 6.2.2.7 (its comment): the page sets up no proactive session; RQ02_0812b (page 34) and Table 5.13a ask for one. */
static void case_6_2_2_10(void)
{
    unsigned sw;
    uint8_t number;

    initial_conditions(true);
    send("AE80 " IA_DISPLAY_TEXT C_SELECT_MF "0000");
    RETURNED("AF80 23029000 0000");
    sw = status();
    CHECK_EQ_U(sw, 0x911Cu);
    /* Step 1 (page 63), a command announced: 'AF 80 81 01 01 00 00'. */
    send("AE80 " IA_SESSION_INDICATION C_SELECT_MF "0000");
    RETURNED("AF80 810101 0000");
    /* "The proactive session is not performed." */
    CHECK(none_after(performed(sw, PROACTIVE_DISPLAY_TEXT, RESPONSE_DISPLAY_TEXT)));

    /* Step 1 again, the command fetched and the terminal at work on it. */
    send("AE80 " IA_DISPLAY_TEXT C_SELECT_MF "0000");
    RETURNED("AF80 23029000 0000");
    number = fetched(status(), PROACTIVE_DISPLAY_TEXT);
    CHECK(number != 0u);
    send("AE80 " IA_SESSION_INDICATION C_SELECT_MF "0000");
    RETURNED("AF80 810101 0000");
    CHECK(none_after(responded(number, RESPONSE_DISPLAY_TEXT)));

    /* Not a step of the page: with no proactive session ongoing the indication has no effect (6.2.2.9 step 1). */
    send("AE80 " IA_SESSION_INDICATION C_SELECT_MF "0000");
    RETURNED("AF80 23029000 0000");
    CHECK(none_after(status()));
}

/* ---- 6.2.2.11 Test case 11: ... Error Action TLV Structure with definite length coding - normal format (page 64) ---- */

static void case_6_2_2_11(void)
{
    initial_conditions(true);
    /*
     * Step 1 (page 64): Error Action TLV, normal format, DISPLAY TEXT; SELECT MF; SELECT DFTEST; SELECT EFTPRU; READ
     * RECORD. 'AB 07 80 01 05 23 02 6X XX', and the proactive session is performed successfully for DISPLAY TEXT.
     */
    send("AA3E " EA_DISPLAY_TEXT C_TO_EFTPRU C_READ_RECORD);
    RETURNED("AB07 800105 2302 6XXX");
    CHECK(none_after(performed(status(), PROACTIVE_DISPLAY_TEXT, RESPONSE_DISPLAY_TEXT)));
    /*
     * Step 2 (page 64): the same with an Error Action TLV of no action before the READ RECORD. 'AB 07 80 01 06 23 02 6X
     * XX', and the proactive session is not performed for DISPLAY TEXT.
     */
    send("AA40 " EA_DISPLAY_TEXT C_TO_EFTPRU EA_NO_ACTION C_READ_RECORD);
    RETURNED("AB07 800106 2302 6XXX");
    CHECK(none_after(status()));
}

/* ---- 6.2.2.12 Test case 12: ... definite length coding - Referenced format (page 64) ---- */

static void case_6_2_2_12(void)
{
    initial_conditions(true);
    /*
     * Step 1 (page 64): Error Action TLV, referenced format, the third record of EFRMA ('03'), PLAY TONE; SELECT MF;
     * SELECT DFTEST; SELECT EFTPRU; READ RECORD. 'AB 07 80 01 05 23 02 6X XX', PLAY TONE performed.
     */
    send("AA25 " EA_RECORD_3 C_TO_EFTPRU C_READ_RECORD);
    RETURNED("AB07 800105 2302 6XXX");
    CHECK(none_after(performed(status(), PROACTIVE_PLAY_TONE, RESPONSE_PLAY_TONE)));
}

/* ---- 6.2.2.13 Test case 13: ... Error Action TLV Structure with indefinite length coding - Normal format (page 65) ---- */

static void case_6_2_2_13(void)
{
    initial_conditions(true);
    /*
     * Step 1 (page 65): Error Action TLV, normal format, DISPLAY TEXT; SELECT MF; SELECT DFTEST; SELECT EFTPRU; READ
     * RECORD. 'AF 80 23 02 90 00 23 02 90 00 23 02 90 00 23 02 6X XX 00 00', DISPLAY TEXT performed.
     */
    send("AE80 " EA_DISPLAY_TEXT C_TO_EFTPRU C_READ_RECORD "0000");
    RETURNED("AF80 23029000 23029000 23029000 2302 6XXX 0000");
    CHECK(none_after(performed(status(), PROACTIVE_DISPLAY_TEXT, RESPONSE_DISPLAY_TEXT)));
    /* Step 2 (page 65): the same with an Error Action TLV of no action before the READ RECORD; DISPLAY TEXT not performed. */
    send("AE80 " EA_DISPLAY_TEXT C_TO_EFTPRU EA_NO_ACTION C_READ_RECORD "0000");
    RETURNED("AF80 23029000 23029000 23029000 2302 6XXX 0000");
    CHECK(none_after(status()));
}

/* ---- 6.2.2.14 Test case 14: ... indefinite length coding - Referenced format (page 65) ---- */

static void case_6_2_2_14(void)
{
    initial_conditions(true);
    /*
     * Step 1 (page 65): Error Action TLV, referenced format, the third record of EFRMA ('03') for PLAY TONE; SELECT MF;
     * SELECT DFTEST; SELECT EFTPRU; READ RECORD. 'AF 80 23 02 90 00 23 02 90 00 23 02 90 00 23 02 6X XX 00 00', PLAY
     * TONE performed.
     */
    send("AE80 " EA_RECORD_3 C_TO_EFTPRU C_READ_RECORD "0000");
    RETURNED("AF80 23029000 23029000 23029000 2302 6XXX 0000");
    CHECK(none_after(performed(status(), PROACTIVE_PLAY_TONE, RESPONSE_PLAY_TONE)));
}

void test_ts103481_622(void)
{
    case_6_2_2_1();
    case_6_2_2_2();
    case_6_2_2_3();
    case_6_2_2_4();
    case_6_2_2_5();
    case_6_2_2_6();
    case_6_2_2_7();
    case_6_2_2_8();
    case_6_2_2_9();
    case_6_2_2_10();
    case_6_2_2_11();
    case_6_2_2_12();
    case_6_2_2_13();
    case_6_2_2_14();
}
