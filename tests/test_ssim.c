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
 * UrdOS tests: the SSIM's AUTHENTICATE with EAP-AKA' (core/src/ssim.c), held to the outside reference the TCA
 * test specification v3.4 gives: test case 8.2.4.21 (pages 500 to 502), whose profile is PE-SSIM-by-Template-1
 * (6.14.19.1, page 334) with PE-AKAParameters-16 (6.14.9.18, pages 265 and 266: Milenage, sqnOptions '0E',
 * networkName "WLAN", authCounterMax '010203'), and whose steps give every command and every answer octet by
 * octet: the AKA'-Identity request and the identity, the AKA'-Challenge and its RES and AT_MAC, EAP-Success.
 * The profile is installed by the card's own interpreter; the commands go to the SSIM's handler as the dispatch
 * of the odd instruction code gives them (C7). tests/test_ssim.py holds the same against Python's cryptography.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "pkg_text.h"
#include "../core/src/internal.h"
#include "urdos/package.h"
#include "urdos/ssim.h"

void test_ssim(void);
bool urdos_pin_is_verified(const urdos_card *card, urdos_pin pin);
void urdos_pin_set_verified(urdos_card *card, urdos_pin pin, bool verified);

static uint8_t memory[65536];

static bool memory_read(void *ctx, uint32_t at, uint8_t *into, size_t len)
{
    (void)ctx;
    if (at > sizeof(memory) || len > sizeof(memory) - at) {
        return false;
    }
    memcpy(into, &memory[at], len);
    return true;
}

static bool memory_write(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    (void)ctx;
    if (at > sizeof(memory) || len > sizeof(memory) - at) {
        return false;
    }
    memcpy(&memory[at], data, len);
    return true;
}

static const urdos_storage plain = { NULL, sizeof(memory), memory_read, memory_write, NULL, NULL, NULL, NULL, NULL };

static urdos_fs fs;
static urdos_card card;
static uint8_t out[URDOS_RESPONSE_MAX];
static urdos_response resp;

/* The profile of test case 8.2.4.21 as far as the SSIM needs it: the MF with PIN 1 and ADM 1, PE-SSIM-by-Template-1, PE-AKAParameters-16. */
#define SSIM_MF                                                                                                       \
    "A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{ 81 00 84 00 9F 24 00 } A6{} } "                     \
    PKG_SMALL_MF "A2{ A0{ 81 01 03 } A1{ A0{ 30{ 80 01 01 81 08 31 32 33 34 FF FF FF FF } "                         \
    "30{ 80 01 0A 81 08 35 35 35 35 35 35 35 35 } } } } "
#define SSIM_TEMPLATE                                                                                                 \
    "BF22{ A0{ 80 00 81 02 00 BF } 81 06 67 81 0F 01 02 13 A2{ A1{ 83 02 7F F5 84 10 A0 00 00 00 87 10 0C FF 33 FF 01 89 00 00 01 00" \
    " C6 02 01 0A } } A3{ A1{ C7 02 2F 06 } } A4{ A1{ 80 01 12 } 83 12 80 10 30 35 35 35 34 34 34 33 33 33 32 32 32 31 31 31 }" \
    " A5{ A1{ 80 01 04 } 83 04 AA AA AA AA } A6{ A1{ 80 01 05 } } } "
#define SSIM_AKA_16                                                                                                   \
    "A4{ A0{ 80 00 81 02 03 96 } A1{ A1{ 80 01 01 81 01 01 82 10 51 22 25 02 14 C3 3E 72 3A 5D D5 23 FC 14 5F C0"     \
    " 83 10 98 1D 46 4C 7C 52 EB 6E 50 36 23 49 84 AD 0B CF 86 03 01 02 03 } } 82 01 0E A6{ 80 04 57 4C 41 4E } } "
#define SSIM_END "AA{ A0{ 80 00 81 02 03 E7 } } "

static const uint8_t SSIM_AID[] = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x87u, 0x10u, 0x0Cu, 0xFFu, 0x33u, 0xFFu, 0x01u, 0x89u, 0x00u, 0x00u, 0x01u, 0x00u };

static urdos_node ssim_adf(void)
{
    urdos_file_info info;

    for (urdos_node node = 0; urdos_fs_info(&fs, node, &info); node++) {
        uint8_t name[URDOS_DF_NAME_MAX];

        if (info.kind == URDOS_FILE_ADF && urdos_fs_df_name(&fs, node, name) == sizeof(SSIM_AID) && memcmp(name, SSIM_AID, sizeof(SSIM_AID)) == 0) {
            return node;
        }
    }
    return URDOS_NODE_NONE;
}

static bool installed_with(const char *text)
{
    static uint8_t package[8192];
    static urdos_install install;
    size_t len = pkg_text(text, package, sizeof(package));
    urdos_fs empty;

    memset(memory, 0, sizeof(memory));
    CHECK_EQ_U(urdos_fs_format(&empty, &plain, 96, 24, 24), URDOS_FS_OK);
    CHECK_EQ_U(urdos_fs_mount(&fs, &plain), URDOS_FS_OK);
    urdos_install_begin_in_place(&install, &fs);
    (void)urdos_install_feed(&install, package, len);
    return len != 0u && urdos_install_finish(&install);
}

/* The card with the SSIM selected, its EAP conversation new. */
static void select_ssim(void)
{
    memset(&card, 0, sizeof(card));
    card.fs = &fs;
    card.sel.adf = ssim_adf();
    card.sel.df = card.sel.adf;
    resp.buf = out;
}

/* One AUTHENTICATE: CLA '00', INS '89', P1, P2 '00', the data or Le, as the text gives them. */
static unsigned authenticate(uint8_t p1, const char *data, uint8_t le)
{
    static uint8_t bytes[300];
    urdos_command cmd;

    memset(&cmd, 0, sizeof(cmd));
    cmd.ins = 0x89u;
    cmd.p1 = p1;
    cmd.has_p3 = true;
    if (data != NULL) {
        cmd.data_len = (uint16_t)pkg_text(data, bytes, sizeof(bytes));
        cmd.data = bytes;
        cmd.p3 = (uint8_t)cmd.data_len;
    } else {
        cmd.p3 = le;
    }
    resp.len = 0;
    return (unsigned)urdos_ssim_authenticate(&card, &cmd, &resp);
}

static bool answer_is(const char *text)
{
    uint8_t want[300];
    size_t len = pkg_text(text, want, sizeof(want));

    return len == resp.len && memcmp(want, resp.buf, len) == 0;
}

static bool status_is(uint8_t value)
{
    urdos_node ef = urdos_fs_child(&fs, ssim_adf(), 0x6F03u);
    uint8_t record[5];

    /* Before any status the record is the template's 'FF FF FF FF 00'; after it, the S-NSSAI and the status. */
    return ef != URDOS_NODE_NONE && urdos_fs_read_record(&fs, ef, 1u, record) &&
           memcmp(record, (value == 0x00u) ? "\xFF\xFF\xFF\xFF" : "\xAA\xAA\xAA\xAA", 4) == 0 && record[4] == value;
}

/* The steps of test case 8.2.4.21 (page 501 and 502), from step 6 on. */
#define STEP_6 "53 10 AA AA AA AA 01 01 00 0C 32 05 00 00 0A 01 00 00"
#define STEP_9 "53 20 AA AA AA AA 02 01 00 1C 32 05 00 00 0E 05 00 10 30 35 35 35 34 34 34 33 33 33 32 32 32 31 31 31"
#define STEP_10                                                                                                       \
    "53 54 AA AA AA AA 01 02 00 50 32 01 00 00 01 05 00 00 81 e9 2b 6c 0e e0 e1 2e bc eb a8 d9 2a 99 df a5"           \
    " 02 05 00 00 BB 52 E9 1C 74 7A c3 ab 2A 5C 23 D1 5E E3 51 D5 18 01 00 01 17 02 00 04 57 4C 41 4E"                \
    " 0B 05 00 00 E9 C8 CD AA 72 E7 E2 E6 F4 2B D1 2D 4E 5D 34 9D"
#define STEP_13 "53 2C AA AA AA AA 02 02 00 28 32 01 00 00 03 03 00 40 28 D7 B0 F2 A2 EC 3D E5 0B 05 00 00 EF FC 74 0F 48 B6 A3 35 10 94 9F 8A 9F 7D 53 75"
#define STEP_14 "53 08 AA AA AA AA 03 03 00 04"

static void test_tca_8_2_4_21(void)
{
    urdos_pin pin1;

    CHECK(installed_with(SSIM_MF SSIM_TEMPLATE SSIM_AKA_16 SSIM_END));
    select_ssim();
    CHECK(card.sel.adf != URDOS_NODE_NONE && urdos_ssim_is(&fs, card.sel.adf));
    /* Step 5: VERIFY PIN pinAppl1; before it the SSIM takes no packet. */
    CHECK_EQ_U(authenticate(0x80u, STEP_6, 0), 0x6982u);
    pin1 = urdos_fs_pin_find(&fs, URDOS_SECRET_PIN, 0x01u, urdos_fs_mf(&fs));
    urdos_pin_set_verified(&card, pin1, true);
    /* Steps 6 to 9: EAP-Request/AKA'-Identity with AT_PERMANENT_ID_REQ; AT_IDENTITY with EF EAPID's identity. */
    CHECK_EQ_U(authenticate(0x80u, STEP_6, 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is(STEP_9));
    CHECK(status_is(0x00u));
    /* Steps 10 to 13: the AKA'-Challenge; RES and AT_MAC of the response as the case gives them. */
    CHECK_EQ_U(authenticate(0x80u, STEP_10, 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is(STEP_13));
    CHECK(status_is(0x01u));
    /* Steps 14 to 17: EAP-Success; the answer is the empty object, the status "Authenticated". */
    CHECK_EQ_U(authenticate(0x80u, STEP_14, 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is("53 00"));
    CHECK(status_is(0x02u));
    /* The same challenge again: its SQN was taken, so AUTN fails as a synchronisation (AT_AUTS, then AT_KDF's copy). */
    CHECK_EQ_U(authenticate(0x80u, STEP_10, 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(resp.len == 2u + 4u + 8u + 16u + 4u && resp.buf[11] == 0x04u && resp.buf[14] == 0x04u && resp.buf[15] == 0x04u);
    CHECK(resp.len >= 4u && memcmp(&resp.buf[resp.len - 4u], "\x18\x01\x00\x01", 4) == 0);
}

static void test_refusals(void)
{
    urdos_pin pin1;

    CHECK(installed_with(SSIM_MF SSIM_TEMPLATE SSIM_AKA_16 SSIM_END));
    select_ssim();
    pin1 = urdos_fs_pin_find(&fs, URDOS_SECRET_PIN, 0x01u, urdos_fs_mf(&fs));
    urdos_pin_set_verified(&card, pin1, true);
    /* An S-NSSAI the SSIM has no record of; P1's algorithm bits; P2; a response before any data; data that is not '53'. */
    CHECK_EQ_U(authenticate(0x80u, "53 10 BB BB BB BB 01 01 00 0C 32 05 00 00 0A 01 00 00", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x6A88u);
    CHECK_EQ_U(authenticate(0x81u, STEP_6, 0), 0x6A86u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x6985u);
    CHECK_EQ_U(authenticate(0x80u, "73 10 AA AA AA AA 01 01 00 0C 32 05 00 00 0A 01 00 00", 0), 0x6700u);
    CHECK_EQ_U(authenticate(0x80u, "53", 0), 0x6700u);
    CHECK_EQ_U(authenticate(0x80u, "53 84 00 00 00 10", 0), 0x6700u);
    /* The object in two blocks: '63 F1', then '62 F3'; the second block again ("retransmit"), then a block too many. */
    CHECK_EQ_U(authenticate(0x80u, "53 10 AA AA AA AA 01 01 00 0C", 0), 0x63F1u);
    CHECK_EQ_U(authenticate(0x00u, "32 05 00 00 0A 01 00 00", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0x40u, "32 05 00 00 0A 01 00 00", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0x00u, "00", 0), 0x6985u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is(STEP_9));
    /*
     * The response in blocks of 16 ('62 F1' while more is left), and its last block again. A second
     * AT_PERMANENT_ID_REQ in one exchange is unexpected (RFC 4187 clause 9.1), so an EAP-Failure ends the first.
     */
    CHECK_EQ_U(authenticate(0x80u, "53 08 AA AA AA AA 04 04 00 04", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9862u);
    CHECK_EQ_U(authenticate(0x80u, STEP_6, 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 16u), 0x62F1u);
    CHECK_EQ_U(resp.len, 16);
    CHECK_EQ_U(authenticate(0x20u, NULL, 16u), 0x62F1u);
    CHECK_EQ_U(authenticate(0x60u, NULL, 16u), 0x62F1u);
    CHECK_EQ_U(authenticate(0x20u, NULL, 16u), 0x9000u);
    CHECK(resp.len == 2u && resp.buf[0] == 0x31u && resp.buf[1] == 0x31u);
    /* EAP Failure: '98 62' and "Held"; a Success no challenge came before: silently ignored. */
    CHECK_EQ_U(authenticate(0x80u, "53 08 AA AA AA AA 04 05 00 04", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9862u);
    CHECK(status_is(0x03u));
    CHECK_EQ_U(authenticate(0x80u, STEP_14, 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x6200u);
    /* A Length beyond the packet: silently ignored. A method this peer lacks: a Nak naming EAP-AKA'. */
    CHECK_EQ_U(authenticate(0x80u, "53 08 AA AA AA AA 01 06 00 09", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x6200u);
    CHECK_EQ_U(authenticate(0x80u, "53 0A AA AA AA AA 01 07 00 06 0D 20", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is("53 0A AA AA AA AA 02 07 00 06 03 32"));
    /* EAP-Request/Identity: EAP-Response/Identity with the SSIM's identity. */
    CHECK_EQ_U(authenticate(0x80u, "53 09 AA AA AA AA 01 08 00 05 01", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is("53 19 AA AA AA AA 02 08 00 15 01 30 35 35 35 34 34 34 33 33 33 32 32 32 31 31 31"));
    /* An AKA'-Identity without an identity request: Client-Error, code 0. */
    CHECK_EQ_U(authenticate(0x80u, "53 0C AA AA AA AA 01 09 00 08 32 05 00 00", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is("53 10 AA AA AA AA 02 09 00 0C 32 0E 00 00 16 01 00 00"));
    /* The challenge with another network name: as if AUTN were incorrect, Authentication-Reject. */
    CHECK_EQ_U(authenticate(0x80u, "53 54 AA AA AA AA 01 02 00 50 32 01 00 00 01 05 00 00 81 e9 2b 6c 0e e0 e1 2e bc eb a8 d9 2a 99 df a5"
                                    " 02 05 00 00 BB 52 E9 1C 74 7A c3 ab 2A 5C 23 D1 5E E3 51 D5 18 01 00 01 17 02 00 04 57 41 4E 4C"
                                    " 0B 05 00 00 E9 C8 CD AA 72 E7 E2 E6 F4 2B D1 2D 4E 5D 34 9D", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is("53 0C AA AA AA AA 02 02 00 08 32 02 00 00"));
    /* AUTN without the AMF separation bit (TS 33.102 v19.1 Annex F, RFC 9048 clause 3.3): Authentication-Reject. */
    CHECK_EQ_U(authenticate(0x80u, "53 54 AA AA AA AA 01 02 00 50 32 01 00 00 01 05 00 00 81 e9 2b 6c 0e e0 e1 2e bc eb a8 d9 2a 99 df a5"
                                    " 02 05 00 00 BB 52 E9 1C 74 7A 43 ab 2A 5C 23 D1 5E E3 51 D5 18 01 00 01 17 02 00 04 57 4C 41 4E"
                                    " 0B 05 00 00 E9 C8 CD AA 72 E7 E2 E6 F4 2B D1 2D 4E 5D 34 9D", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is("53 0C AA AA AA AA 02 02 00 08 32 02 00 00"));
    /* A KDF it does not take first and '01' after it: the response asks for '01' alone (RFC 9048 clause 3.2). */
    CHECK_EQ_U(authenticate(0x80u, "53 58 AA AA AA AA 01 02 00 54 32 01 00 00 01 05 00 00 81 e9 2b 6c 0e e0 e1 2e bc eb a8 d9 2a 99 df a5"
                                    " 02 05 00 00 BB 52 E9 1C 74 7A c3 ab 2A 5C 23 D1 5E E3 51 D5 18 01 00 02 18 01 00 01 17 02 00 04 57 4C 41 4E"
                                    " 0B 05 00 00 E9 C8 CD AA 72 E7 E2 E6 F4 2B D1 2D 4E 5D 34 9D", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is("53 10 AA AA AA AA 02 02 00 0C 32 01 00 00 18 01 00 01"));
    /* An AT_MAC that is not the server's: Client-Error (AUTN was good, so its SEQ is taken: K_aut comes from CK and IK). */
    CHECK_EQ_U(authenticate(0x80u, "53 54 AA AA AA AA 01 02 00 50 32 01 00 00 01 05 00 00 81 e9 2b 6c 0e e0 e1 2e bc eb a8 d9 2a 99 df a5"
                                    " 02 05 00 00 BB 52 E9 1C 74 7A c3 ab 2A 5C 23 D1 5E E3 51 D5 18 01 00 01 17 02 00 04 57 4C 41 4E"
                                    " 0B 05 00 00 E9 C8 CD AA 72 E7 E2 E6 F4 2B D1 2D 4E 5D 34 9E", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is("53 10 AA AA AA AA 02 02 00 0C 32 0E 00 00 16 01 00 00"));
    /* AT_RAND twice: a duplicate attribute, Client-Error (RFC 4187 clause 6.3.1). */
    CHECK_EQ_U(authenticate(0x80u, "53 68 AA AA AA AA 01 02 00 64 32 01 00 00 01 05 00 00 81 e9 2b 6c 0e e0 e1 2e bc eb a8 d9 2a 99 df a5"
                                    " 01 05 00 00 81 e9 2b 6c 0e e0 e1 2e bc eb a8 d9 2a 99 df a5"
                                    " 02 05 00 00 BB 52 E9 1C 74 7A c3 ab 2A 5C 23 D1 5E E3 51 D5 18 01 00 01 17 02 00 04 57 4C 41 4E"
                                    " 0B 05 00 00 E9 C8 CD AA 72 E7 E2 E6 F4 2B D1 2D 4E 5D 34 9D", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is("53 10 AA AA AA AA 02 02 00 0C 32 0E 00 00 16 01 00 00"));
    /* The selection of an ADF that is no SSIM, and a current DF outside it: conditions not satisfied. */
    card.sel.df = urdos_fs_mf(&fs);
    CHECK_EQ_U(authenticate(0x80u, STEP_6, 0), 0x6985u);
}

/* Test case 8.2.4.22 (page 502): the same SSIM with Tuak (PE-AKAParameters-17, page 266); step 7 is '62 F3'. */
#define SSIM_AKA_17                                                                                                   \
    "A4{ A0{ 80 00 81 02 03 97 } A1{ A1{ 80 01 02 81 01 01 82 10 AB AB AB AB AB AB AB AB AB AB AB AB AB AB AB AB"     \
    " 83 20 bd 04 d9 53 0e 87 51 3c 5d 83 7a c2 ad 95 46 23 a8 e2 33 0c 11 53 05 a7 3e b4 5d 1f 40 cc cb ff"          \
    " 86 03 01 02 03 } } 82 01 0E A6{ 80 04 57 4C 41 4E } } "

static void test_tca_8_2_4_22(void)
{
    CHECK(installed_with(SSIM_MF SSIM_TEMPLATE SSIM_AKA_17 SSIM_END));
    select_ssim();
    urdos_pin_set_verified(&card, urdos_fs_pin_find(&fs, URDOS_SECRET_PIN, 0x01u, urdos_fs_mf(&fs)), true);
    CHECK_EQ_U(authenticate(0x80u, "53 10 AA AA AA AA 01 01 00 0C 32 05 00 00 0A 01 00 00", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is(STEP_9));
}

/*
 * Every attribute type (RFC 4187 clause 11, RFC 9048 clauses 3.1 and 3.2), one at a time in an AKA'-Identity
 * request beside AT_PERMANENT_ID_REQ, with a Length of 1, each the first round of an exchange (EAP-Request/Identity
 * before it). RFC 9048 Table 1's column (1): a skippable type the table does not have is ignored (AT_BIDDING, 136,
 * among them: "This attribute is not included in EAP-AKA' messages"); every other type is a Client-Error: a second
 * identity request (the three are "mutually exclusive"), the ones the column has as "0" (AT_KDF, AT_KDF_INPUT,
 * AT_IV, AT_ENCR_DATA, AT_NEXT_PSEUDONYM, AT_NEXT_REAUTH_ID, AT_CHECKCODE, AT_RESULT_IND, ...), the nested
 * AT_PADDING, and the non-skippable ones it does not have (RFC 4187 clauses 6.3.1 and 8.1).
 */
static void test_attributes(void)
{
    char text[160];
    unsigned answered = 0;
    unsigned refused = 0;

    CHECK(installed_with(SSIM_MF SSIM_TEMPLATE SSIM_AKA_16 SSIM_END));
    select_ssim();
    urdos_pin_set_verified(&card, urdos_fs_pin_find(&fs, URDOS_SECRET_PIN, 0x01u, urdos_fs_mf(&fs)), true);
    for (unsigned type = 0; type <= 255u; type++) {
        bool read = type >= 128u && type != 129u && type != 130u && type != 132u && type != 133u && type != 134u && type != 135u;

        CHECK_EQ_U(authenticate(0x80u, "53 09 AA AA AA AA 01 08 00 05 01", 0), 0x62F3u);
        CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
        (void)snprintf(text, sizeof(text), "53 14 AA AA AA AA 01 01 00 10 32 05 00 00 0A 01 00 00 %02X 01 00 00", type);
        CHECK_EQ_U(authenticate(0x80u, text, 0), 0x62F3u);
        CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
        if (read) {
            CHECK(answer_is(STEP_9));
            answered++;
        } else {
            CHECK(answer_is("53 10 AA AA AA AA 02 01 00 0C 32 0E 00 00 16 01 00 00"));
            refused++;
        }
    }
    CHECK_EQ_U(answered, 122u);
    CHECK_EQ_U(refused, 134u);
}

/*
 * (1) TCA v3.4.1 Annex A 9.11's NOTE, "Number of records shall be identical in EFNSSAI and EFEAPSTATUS":
 * decided as the 124 conditions of TS 31.102: the profile maker's, not checked at installation; the SSIM
 * then answers '65 81' where EF EAPSTATUS has no record for an S-NSSAI it supports. (2) The SSIM's
 * AKA'-Notification on the shared engine: one before the challenge round (P bit 1) answered without AT_MAC.
 */
#define SSIM_TEMPLATE_TWO_NSSAI                                                                                       \
    "BF22{ A0{ 80 00 81 02 00 BF } 81 06 67 81 0F 01 02 13 A2{ A1{ 83 02 7F F5 84 10 A0 00 00 00 87 10 0C FF 33 FF 01 89 00 00 01 00" \
    " C6 02 01 0A } } A3{ A1{ C7 02 2F 06 } } A4{ A1{ 80 01 12 } 83 12 80 10 30 35 35 35 34 34 34 33 33 33 32 32 32 31 31 31 }" \
    " A5{ A1{ 80 01 08 } 83 08 AA AA AA AA BB BB BB BB } A6{ A1{ 80 01 05 } } } "

static void test_new_rows(void)
{
    CHECK(installed_with(SSIM_MF SSIM_TEMPLATE_TWO_NSSAI SSIM_AKA_16 SSIM_END));
    select_ssim();
    urdos_pin_set_verified(&card, urdos_fs_pin_find(&fs, URDOS_SECRET_PIN, 0x01u, urdos_fs_mf(&fs)), true);
    /* The second S-NSSAI: the identity round goes (no status is written for it), the challenge's "Authenticating" cannot be. */
    CHECK_EQ_U(authenticate(0x80u, "53 10 BB BB BB BB 01 01 00 0C 32 05 00 00 0A 01 00 00", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK_EQ_U(authenticate(0x80u, "53 54 BB BB BB BB 01 02 00 50 32 01 00 00 01 05 00 00 81 e9 2b 6c 0e e0 e1 2e bc eb a8 d9 2a 99 df a5"
                                    " 02 05 00 00 BB 52 E9 1C 74 7A c3 ab 2A 5C 23 D1 5E E3 51 D5 18 01 00 01 17 02 00 04 57 4C 41 4E"
                                    " 0B 05 00 00 E9 C8 CD AA 72 E7 E2 E6 F4 2B D1 2D 4E 5D 34 9D", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x6581u);
    /* The first S-NSSAI: a notification before the challenge, "General failure" (16384), answered without AT_MAC; then EAP-Failure. */
    CHECK_EQ_U(authenticate(0x80u, "53 10 AA AA AA AA 01 03 00 0C 32 0C 00 00 0C 01 40 00", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9000u);
    CHECK(answer_is("53 0C AA AA AA AA 02 03 00 08 32 0C 00 00"));
    CHECK_EQ_U(authenticate(0x80u, "53 08 AA AA AA AA 04 03 00 04", 0), 0x62F3u);
    CHECK_EQ_U(authenticate(0xA0u, NULL, 0x00u), 0x9862u);
    CHECK(status_is(0x03u));
}

void test_ssim(void)
{
    test_new_rows();
    test_attributes();
    test_tca_8_2_4_21();
    test_tca_8_2_4_22();
    test_refusals();
}
