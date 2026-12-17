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
 * UrdOS tests: the profile package's every element and every warning. TCA eUICC Profile Package v3.4.1:
 * C30, every PEStatus warning in EUICCResponses of eight (clause 8.11); the IoT Minimal Profile (clauses
 * 7.5, 8.2.1, 8.3.4.8, 8.5 and Annex A clause 9.10); PE-EAP (clause 8.3.4.7, Annex A 9.8); PE-SSIM and
 * ssimParameters (clauses 8.3.4.9 and 8.4.2, Annex A 9.11); PE-NonStandard (clause 8.9); the header's
 * connectivityParameters (SGP.32 v1.3 clause 2.4.4); SGP.22 v2.7 clause 3.4.3's EF '2F07'; the SFIs of
 * TS 31.102 v19.5 Annex H; the universal PIN no PE makes. The packages are text (tests/pkg_text.h) built
 * from the module's tags; the ones encoded with pySim are tests/test_pkg_t20.py's.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "pkg_text.h"
#include "urdos/features.h"
#include "urdos/package.h"
#include "urdos/ssim.h"

void test_pkg_t20(void);

static uint8_t memory[65536];
static uint8_t empty_image[sizeof(memory)];
static uint8_t after_whole[sizeof(memory)];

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
static urdos_install installation;
static urdos_install_report report;
static bool installed;
static uint8_t response[URDOS_INSTALL_RESPONSE_MAX];
static size_t response_len;
static unsigned draws;

/* The card's generator as a download gives it: a count of the octets asked, and a pattern the test can see. */
static bool random_for_test(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    for (size_t i = 0; i < len; i++) {
        out[i] = (uint8_t)(0xA0u + i);
    }
    draws += (unsigned)len;
    return true;
}

static void run(const uint8_t *package, size_t len, size_t piece, bool with_random)
{
    size_t at = 0;
    bool goes_on = true;

    memcpy(memory, empty_image, sizeof(memory));
    CHECK_EQ_U(urdos_fs_mount(&fs, &plain), URDOS_FS_OK);
    /* The caller's transactions (none here): what a download does on a profile's slice. */
    urdos_install_begin_in_place(&installation, &fs);
    if (with_random) {
        installation.random = random_for_test;
        installation.random_ctx = NULL;
    }
    while (at < len && goes_on) {
        size_t take = (piece == 0u || piece > len - at) ? len - at : piece;

        goes_on = urdos_install_feed(&installation, &package[at], take);
        at += take;
    }
    installed = urdos_install_finish(&installation);
    report = *urdos_install_result(&installation);
    response_len = urdos_install_response(&installation, response, sizeof(response));
}

/* Whole, then octet by octet: the same report, answer and file system. */
static void install_with(const char *text, bool with_random)
{
    static uint8_t package[16384];
    static urdos_install_report whole;
    static uint8_t whole_response[URDOS_INSTALL_RESPONSE_MAX];
    size_t whole_len;
    size_t len = pkg_text(text, package, sizeof(package));
    bool whole_installed;

    CHECK(len > 0u);
    run(package, len, 0, with_random);
    whole = report;
    whole_installed = installed;
    whole_len = response_len;
    memcpy(whole_response, response, response_len);
    memcpy(after_whole, memory, sizeof(memory));
    run(package, len, 1, with_random);
    CHECK(installed == whole_installed);
    CHECK(memcmp(&report, &whole, sizeof(report)) == 0);
    CHECK(response_len == whole_len && memcmp(response, whole_response, whole_len) == 0);
    CHECK(memcmp(memory, after_whole, sizeof(memory)) == 0);
}

static void install(const char *text)
{
    install_with(text, false);
}

static void ended(unsigned status)
{
    CHECK(report.count > 0u);
    if (report.count == 0u) {
        return;
    }
    CHECK_EQ_U(report.status[report.count - 1u].status, status);
    CHECK(installed == (status == URDOS_PE_OK));
}

static bool response_is(const char *text)
{
    uint8_t want[URDOS_INSTALL_RESPONSE_MAX];
    size_t len = pkg_text(text, want, sizeof(want));

    return len == response_len && memcmp(want, response, len) == 0;
}

static urdos_node at_path(uint16_t a, uint16_t b, uint16_t c)
{
    urdos_node node = urdos_fs_mf(&fs);

    if (a != 0u && node != URDOS_NODE_NONE) {
        node = urdos_fs_child(&fs, node, a);
    }
    if (b != 0u && node != URDOS_NODE_NONE) {
        node = urdos_fs_child(&fs, node, b);
    }
    if (c != 0u && node != URDOS_NODE_NONE) {
        node = urdos_fs_child(&fs, node, c);
    }
    return node;
}

/* The ADF of a name, among the MF's children. */
static urdos_node adf_named(const uint8_t *name, size_t len)
{
    urdos_file_info info;

    for (urdos_node node = 0; urdos_fs_info(&fs, node, &info); node++) {
        uint8_t have[URDOS_DF_NAME_MAX];

        if (info.kind == URDOS_FILE_ADF && urdos_fs_df_name(&fs, node, have) == len && memcmp(have, name, len) == 0) {
            return node;
        }
    }
    return URDOS_NODE_NONE;
}

static bool content_is(urdos_node ef, uint32_t offset, const char *text)
{
    uint8_t want[256];
    uint8_t have[256];
    size_t len = pkg_text(text, want, sizeof(want));

    return ef != URDOS_NODE_NONE && len > 0u && urdos_fs_read(&fs, ef, offset, have, len) && memcmp(want, have, len) == 0;
}

/* ---- C30: every warning ---- */

#define T_HEADER "A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} } "
#define T_END "AA{ A0{ 80 00 81 01 1F } } "

static void test_every_warning(void)
{
    char text[4096];
    size_t at = 0;

    /* Twenty elements, each a warning: fifteen kept in two EUICCResponses (8 and 7 with the ok), five counted and said. */
    at += (size_t)snprintf(&text[at], sizeof(text) - at, "%s", T_HEADER);
    for (unsigned i = 1; i <= 20u; i++) {
        at += (size_t)snprintf(&text[at], sizeof(text) - at, "A9{ A0{ 81 01 %02X } 81 02 2A 03 82 00 } ", i);
    }
    (void)snprintf(&text[at], sizeof(text) - at, "%s", T_END);
    install(text);
    ended(URDOS_PE_OK);
    CHECK_EQ_U(report.count, URDOS_INSTALL_WARNINGS + 1u);
    CHECK_EQ_U(report.warnings_dropped, 5);
    for (unsigned i = 0; i < URDOS_INSTALL_WARNINGS; i++) {
        CHECK_EQ_U(report.status[i].status, URDOS_PE_PE_NOT_SUPPORTED);
        CHECK_EQ_U(report.status[i].identification, i + 1u);
    }
    /*
     * The first EUICCResponse: eight PEStatus of 11 octets ('30 09', status '80 01 01', identification '81 01 nn', offset
     * '83 01 07', where the issuer begins); the second: seven and the ok, then the statusMessage.
     */
    {
        static const char *const message = "5 further warnings not listed";
        size_t first = 2u + 2u + 8u * 11u;
        char want[2048];
        size_t w = 0;

        w += (size_t)snprintf(&want[w], sizeof(want) - w, "30 %02X A0 %02X ", (unsigned)(first - 2u), 8u * 11u);
        for (unsigned i = 1; i <= 8u; i++) {
            w += (size_t)snprintf(&want[w], sizeof(want) - w, "30 09 80 01 01 81 01 %02X 83 01 07 ", i);
        }
        w += (size_t)snprintf(&want[w], sizeof(want) - w, "30 %02X A0 %02X ", (unsigned)(2u + 7u * 11u + 5u + 2u + strlen(message)),
                              (unsigned)(7u * 11u + 5u));
        for (unsigned i = 9; i <= 15u; i++) {
            w += (size_t)snprintf(&want[w], sizeof(want) - w, "30 09 80 01 01 81 01 %02X 83 01 07 ", i);
        }
        w += (size_t)snprintf(&want[w], sizeof(want) - w, "30 03 80 01 00 82 %02X", (unsigned)strlen(message));
        for (size_t i = 0; message[i] != '\0'; i++) {
            w += (size_t)snprintf(&want[w], sizeof(want) - w, " %02X", (unsigned)(uint8_t)message[i]);
        }
        CHECK(response_is(want));
        CHECK(response_len <= URDOS_INSTALL_RESPONSE_MAX);
    }
    /* Eight warnings and the ok: two EUICCResponses, the second the ok alone; no statusMessage. */
    at = 0;
    at += (size_t)snprintf(&text[at], sizeof(text) - at, "%s", T_HEADER);
    for (unsigned i = 1; i <= 8u; i++) {
        at += (size_t)snprintf(&text[at], sizeof(text) - at, "A9{ A0{ 81 01 %02X } 81 02 2A 03 82 00 } ", i);
    }
    (void)snprintf(&text[at], sizeof(text) - at, "%s", T_END);
    install(text);
    ended(URDOS_PE_OK);
    CHECK_EQ_U(report.count, 9);
    CHECK_EQ_U(report.warnings_dropped, 0);
    CHECK(response_len == 2u + 2u + 8u * 11u + 9u && memcmp(&response[response_len - 9u], "\x30\x07\xA0\x05\x30\x03\x80\x01\x00", 9) == 0);
    /* An abort after warnings: the flag in the last EUICCResponse only. */
    at = 0;
    at += (size_t)snprintf(&text[at], sizeof(text) - at, "%s", T_HEADER);
    for (unsigned i = 1; i <= 9u; i++) {
        at += (size_t)snprintf(&text[at], sizeof(text) - at, "A9{ A0{ 81 01 %02X } 81 02 2A 03 82 00 } ", i);
    }
    (void)snprintf(&text[at], sizeof(text) - at, "A9{ A0{ 80 00 81 01 30 } 81 02 2A 03 82 00 } %s", T_END);
    install(text);
    ended(URDOS_PE_PE_NOT_SUPPORTED);
    CHECK_EQ_U(report.count, 10);
    CHECK(report.aborted);
    CHECK(response_len > 2u && response[response_len - 2u] == 0x81u && response[response_len - 1u] == 0x00u);
    CHECK_EQ_U(response[1], 2u + 8u * 11u);
    /* The first EUICCResponse ends where the second begins, without the flag. */
    CHECK_EQ_U(response[2u + 2u + 8u * 11u], 0x30);
    /*
     * The reader's r10: seventeen warnings, then a mandated element refused: fifteen kept, two counted; the last
     * EUICCResponse has the flag, then the statusMessage after it (clause 8.11's order), of 2 to 64 octets.
     */
    at = 0;
    at += (size_t)snprintf(&text[at], sizeof(text) - at, "%s", T_HEADER);
    for (unsigned i = 1; i <= 17u; i++) {
        at += (size_t)snprintf(&text[at], sizeof(text) - at, "A9{ A0{ 81 01 %02X } 81 02 2A 03 82 00 } ", i);
    }
    (void)snprintf(&text[at], sizeof(text) - at, "A9{ A0{ 80 00 81 01 30 } 81 02 2A 03 82 00 } %s", T_END);
    install(text);
    ended(URDOS_PE_PE_NOT_SUPPORTED);
    CHECK(report.aborted);
    CHECK_EQ_U(report.warnings_dropped, 2);
    {
        static const char message[] = "2 further warnings not listed";
        size_t tail = 2u + 2u + sizeof(message) - 1u;

        CHECK(response_len > tail && response[response_len - tail] == 0x81u && response[response_len - tail + 1u] == 0x00u &&
              response[response_len - tail + 2u] == 0x82u && response[response_len - tail + 3u] == sizeof(message) - 1u &&
              memcmp(&response[response_len - tail + 4u], message, sizeof(message) - 1u) == 0);
        CHECK(sizeof(message) - 1u >= 2u && sizeof(message) - 1u <= 64u);
    }
    /* The longest message there is, of 65535 counted, is within the module's 64. */
    CHECK(strlen("65535 further warnings not listed") <= 64u);
    /*
     * One PE that gives a status twice is reported once: two ISIMs made by one element, each
     * with an EF IST that asks for services the build lacks (clause 8.3.5, page 45,
     * "feature-not-supported" per table). Two linked DFs did this until DF links were built.
     */
    install(PKG_SMALL_HEADER PKG_SMALL_MF PKG_SMALL_PUK PKG_SMALL_PIN_MF
            "A1{ A0{ 81 01 04 } A1{ 30{ "
            "62{ 82 02 78 21 83 02 7F 31 84 10 A0 00 00 00 87 10 04 FF FF FF FF 89 00 00 01 00 8B 03 2F 06 01 C6 02 01 0A } "
            "62{ 82 02 41 21 83 02 6F 07 8B 03 2F 06 01 80 01 03 } 81 03 FF FF FF 80 00 "
            "62{ 82 02 78 21 83 02 7F 32 84 10 A0 00 00 00 87 10 04 FF FF FF FF 89 00 00 02 00 8B 03 2F 06 01 C6 02 01 0A } "
            "62{ 82 02 41 21 83 02 6F 07 8B 03 2F 06 01 80 01 03 } 81 03 FF FF FF } } } " PKG_SMALL_END);
    ended(URDOS_PE_OK);
    CHECK_EQ_U(report.count, URDOS_INSTALL_SERVICE_WARNINGS ? 2u : 1u);
    if (URDOS_INSTALL_SERVICE_WARNINGS) {
        CHECK_EQ_U(report.status[0].status, URDOS_PE_FEATURE_NOT_SUPPORTED);
        CHECK_EQ_U(report.status[0].identification, 4);
    }
}

/* ---- the IoT Minimal Profile ---- */

/* An IoT header: version 3.3, USIM and Milenage, the iot template, iotOptions with a PIX of seven octets. */
#define IOT_PIX "10 02 FF FF FF FF 89"
#define IOT_HEADER                                                                                                    \
    "A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{ 81 00 84 00 } A6{ 06 06 67 81 0F 01 02 11 }"       \
    " A9{ 80 07 " IOT_PIX " } } "
/* PE-IoT with what it has to give: EF IMSI [9] and EF ACC [18]; the rest as the template has it. */
#define IOT_OPEN "BF20{ A0{ 81 01 03 } 81 06 67 81 0F 01 02 11 "
#define IOT_FILES "A9{ 83 09 08 09 10 10 00 00 00 00 10 } B2{ 83 02 00 01 } "
#define IOT_ELEMENT IOT_OPEN IOT_FILES "} "
#define IOT_END "AA{ A0{ 81 01 09 } } "

static void check_iot_files(void)
{
    static const uint8_t aid[] = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x87u, 0x10u, 0x02u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x89u };
    urdos_node mf = urdos_fs_mf(&fs);
    urdos_node usim = adf_named(aid, sizeof(aid));
    urdos_file_info info;
    uint8_t refs[URDOS_PIN_REFS_MAX];
    uint8_t record[64];

    CHECK(mf != URDOS_NODE_NONE && usim != URDOS_NODE_NONE);
    /* Note 1: the MF's PIN status template '010A'; its rule 7 of EF ARR '2F06'. */
    CHECK(urdos_fs_pin_refs(&fs, mf, refs) == 2u && refs[0] == 0x01u && refs[1] == 0x0Au);
    CHECK(urdos_fs_info(&fs, mf, &info) && info.arr_fid == 0x2F06u && info.arr_record == 7u);
    /* Note 3: EF ICCID from the header, each octet's digits swapped. */
    CHECK(content_is(at_path(0x2FE2u, 0, 0), 0u, "89 88 20 12 34 56 78 90 12 3F"));
    /* Note 4: EF DIR, one record of the ADF USIM's AID, RID and PIX. */
    CHECK(urdos_fs_info(&fs, at_path(0x2F00u, 0, 0), &info) && info.record_length == 16u && info.record_count == 1u);
    CHECK(urdos_fs_read_record(&fs, at_path(0x2F00u, 0, 0), 1u, record) && memcmp(record, "\x61\x0E\x4F\x0C", 4) == 0 && memcmp(&record[4], aid, sizeof(aid)) == 0);
    /* Note 7: EF ARR, eight records of 33: the rules of clause 9.10.3, 'FF' after each. */
    CHECK(urdos_fs_info(&fs, at_path(0x2F06u, 0, 0), &info) && info.record_length == 33u && info.record_count == 8u);
    CHECK(content_is(at_path(0x2F06u, 0, 0), 0u, "80 01 01 90 00 80 01 02 A4 06 83 01 01 95 01 08 80 01 58 A4 06 83 01 0A 95 01 08 FF FF FF FF FF FF"));
    CHECK(content_is(at_path(0x2F06u, 0, 0), 33u, "80 01 01 A4 06 83 01 01 95 01 08 80 01 5A A4 06 83 01 0A 95 01 08 FF"));
    CHECK(content_is(at_path(0x2F06u, 0, 0), 2u * 33u, "80 01 5B A4 06 83 01 0A 95 01 08 FF"));
    CHECK(content_is(at_path(0x2F06u, 0, 0), 3u * 33u, "80 01 03 A4 06 83 01 01 95 01 08 80 01 58 A4 06 83 01 0A 95 01 08 FF"));
    CHECK(content_is(at_path(0x2F06u, 0, 0), 4u * 33u, "80 01 01 90 00 80 01 5A A4 06 83 01 0A 95 01 08 FF"));
    CHECK(content_is(at_path(0x2F06u, 0, 0), 5u * 33u, "80 01 01 90 00 80 01 18 A4 06 83 01 0A 95 01 08 80 01 42 97 00 FF"));
    CHECK(content_is(at_path(0x2F06u, 0, 0), 6u * 33u, "80 01 5E A4 06 83 01 0A 95 01 08 FF"));
    CHECK(content_is(at_path(0x2F06u, 0, 0), 7u * 33u,
                     "80 01 01 A4 06 83 01 01 95 01 08 80 01 02 A4 06 83 01 81 95 01 08 80 01 58 A4 06 83 01 0A 95 01 08"));
    /* Notes 2 and 4: the ADF USIM's PIN status template '01810A' and its rule 7. */
    CHECK(urdos_fs_pin_refs(&fs, usim, refs) == 3u && refs[0] == 0x01u && refs[1] == 0x81u && refs[2] == 0x0Au);
    /* Note 5: its EF ARR is a link to the MF's. */
    CHECK(urdos_fs_info(&fs, urdos_fs_child(&fs, usim, 0x6F06u), &info) && info.link == at_path(0x2F06u, 0, 0) && info.sfi == 0x17u);
    CHECK(content_is(urdos_fs_child(&fs, usim, 0x6F07u), 0u, "08 09 10 10 00 00 00 00 10"));
    CHECK(content_is(urdos_fs_child(&fs, usim, 0x6F38u), 0u, "00 00 00 00 01 00"));
    CHECK(content_is(urdos_fs_child(&fs, usim, 0x6F7Eu), 0u, "FF FF FF FF FF FF FF 00 00 FF 01"));
}

static void check_pin(uint8_t reference, urdos_node context, const char *value, uint8_t flags, uint8_t left)
{
    urdos_pin pin = urdos_fs_pin_find(&fs, URDOS_SECRET_PIN, reference, context);
    urdos_pin_info info;
    uint8_t want[URDOS_PIN_VALUE_SIZE];

    CHECK(pin != URDOS_PIN_NONE && urdos_fs_pin_info(&fs, pin, &info));
    if (pin == URDOS_PIN_NONE) {
        return;
    }
    CHECK_EQ_U(info.context, context);
    CHECK_EQ_U(info.flags, flags);
    CHECK_EQ_U(info.tries_max, 3);
    CHECK_EQ_U(info.tries_left, left);
    if (value != NULL) {
        CHECK(pkg_text(value, want, sizeof(want)) == sizeof(want) && memcmp(info.value, want, sizeof(want)) == 0);
    }
}

static void test_iot(void)
{
    static const uint8_t aid[] = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x87u, 0x10u, 0x02u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x89u };
    urdos_node usim;

    /* The smallest IoT Minimal Profile: the header, PE-IoT with EF IMSI and EF ACC, the end. */
    draws = 0;
    install_with(IOT_HEADER IOT_ELEMENT IOT_END, true);
    ended(URDOS_PE_OK);
    CHECK_EQ_U(report.count, 1);
    check_iot_files();
    usim = adf_named(aid, sizeof(aid));
    /* Clause 8.5.1: PIN1 '31313131FFFFFFFF' with the attributes 6 and '33'; the ADF's local PIN1 with 7; ADM1 at random, blocked. */
    check_pin(0x01u, urdos_fs_mf(&fs), "31 31 31 31 FF FF FF FF", 6u, 3u);
    check_pin(0x81u, usim, "31 31 31 31 FF FF FF FF", 7u, 3u);
    check_pin(0x0Au, urdos_fs_mf(&fs), "A0 A1 A2 A3 A4 A5 A6 A7", URDOS_PIN_ENABLED, 0u);
    CHECK_EQ_U(draws, 2u * URDOS_PIN_VALUE_SIZE); /* once per run, whole and octet by octet */
    /* The image tool has no generator: ADM1 is blocked with 'FF' octets. */
    install(IOT_HEADER IOT_ELEMENT IOT_END);
    ended(URDOS_PE_OK);
    check_pin(0x0Au, urdos_fs_mf(&fs), "FF FF FF FF FF FF FF FF", URDOS_PIN_ENABLED, 0u);

    /* PUK and PIN codes "right after the Profile header", then PE-IoT, then the ADF USIM's own PIN codes (its PIN context). */
    install(IOT_HEADER "A3{ A0{ 81 01 01 } A1{ 30{ 80 01 01 81 08 31 32 33 34 35 36 37 38 } } } "
            "A2{ A0{ 81 01 02 } A1{ A0{ 30{ 80 01 01 81 08 32 32 32 32 FF FF FF FF 82 01 01 } 30{ 80 01 0A 81 08 35 35 35 35 35 35 35 35 } } } } "
            IOT_ELEMENT "A2{ A0{ 81 01 04 } A1{ A0{ 30{ 80 02 00 81 81 08 39 39 39 39 FF FF FF FF } } } } " IOT_END);
    ended(URDOS_PE_OK);
    CHECK_EQ_U(report.count, 1);
    check_iot_files();
    usim = adf_named(aid, sizeof(aid));
    check_pin(0x01u, urdos_fs_mf(&fs), "32 32 32 32 FF FF FF FF", 7u, 3u);
    check_pin(0x0Au, urdos_fs_mf(&fs), "35 35 35 35 35 35 35 35", 7u, 3u);
    check_pin(0x81u, usim, "39 39 39 39 FF FF FF FF", 7u, 3u);
    /* The MF made for the codes before PE-IoT takes no change from PE-IoT's mf member. */
    install(IOT_HEADER "A3{ A0{ 81 01 01 } A1{ 30{ 80 01 01 81 08 31 32 33 34 35 36 37 38 } } } "
            IOT_OPEN "A2{ A1{ 8A 01 05 } } " IOT_FILES "} " IOT_END);
    ended(URDOS_PE_BAD_VALUES);
    /* A global PIN after PE-IoT goes to the ADF USIM, where only local ones are. */
    install(IOT_HEADER IOT_ELEMENT "A2{ A0{ 81 01 04 } A1{ A0{ 30{ 80 01 01 81 08 39 39 39 39 FF FF FF FF } } } } " IOT_END);
    ended(URDOS_PE_BAD_VALUES);

    /* The ADF USIM's name and identifier given by the profile override the notes; the template's other defaults stay. */
    install(IOT_HEADER IOT_OPEN "A8{ A1{ 83 02 7F F2 84 10 " PKG_USIM_AID " C6 03 01 81 0A } } " IOT_FILES "} " IOT_END);
    ended(URDOS_PE_OK);
    {
        static const uint8_t named[] = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x87u, 0x10u, 0x02u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x89u, 0x00u, 0x00u, 0x01u, 0x00u };

        CHECK(adf_named(named, sizeof(named)) != URDOS_NODE_NONE);
    }
    /* EF ARR of the ADF USIM made an independent file by an empty linkPath, with its sizes (TCA test case 8.2.13.9). */
    install(IOT_HEADER IOT_OPEN "A9{ 83 09 08 09 10 10 00 00 00 00 10 } AA{ A1{ 82 04 42 21 00 10 80 01 20 C7 00 } 83 05 80 01 01 90 00 } "
            "B2{ 83 02 00 01 } } " IOT_END);
    ended(URDOS_PE_OK);
    {
        urdos_file_info info;
        urdos_node arr = urdos_fs_child(&fs, adf_named(aid, sizeof(aid)), 0x6F06u);

        CHECK(urdos_fs_info(&fs, arr, &info) && info.link == URDOS_NODE_NONE && info.record_length == 16u && info.record_count == 2u);
        CHECK(content_is(arr, 0u, "80 01 01 90 00 FF"));
    }
    /* EF ARR's default altered as clause 9.10.3.1 shows: rule 2's Activate made PIN1. */
    install(IOT_HEADER IOT_OPEN "A6{ 82 01 23 83 01 11 82 01 0A 83 01 4A } " IOT_FILES "} " IOT_END);
    ended(URDOS_PE_OK);
    CHECK(content_is(at_path(0x2F06u, 0, 0), 33u, "80 01 11 A4 06 83 01 01 95 01 08 80 01 4A A4 06 83 01 0A 95 01 08 FF"));
    /* PE-OPT-IoT after PE-IoT: DF 5GS with note 1's '010A' and its files. */
    install(IOT_HEADER IOT_ELEMENT "BF21{ A0{ 81 01 05 } 81 06 67 81 0F 01 02 12 AD{} AE{} } " IOT_END);
    ended(URDOS_PE_OK);
    {
        uint8_t refs[URDOS_PIN_REFS_MAX];
        urdos_node df = urdos_fs_child(&fs, adf_named(aid, sizeof(aid)), 0x5FC0u);

        CHECK(df != URDOS_NODE_NONE && urdos_fs_pin_refs(&fs, df, refs) == 2u && refs[0] == 0x01u && refs[1] == 0x0Au);
        CHECK(content_is(urdos_fs_child(&fs, df, 0x4F01u), 0u, "FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF 00 00 00 01"));
    }
    /* The order of clauses 7.4 and 7.5: no PE-MF in an IoT Minimal Profile, no PE-OPT-IoT before PE-IoT, no PE-IoT twice. */
    install(IOT_HEADER PKG_SMALL_MF IOT_END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(IOT_HEADER "BF21{ A0{ 81 01 05 } 81 06 67 81 0F 01 02 12 AD{} } " IOT_ELEMENT IOT_END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(IOT_HEADER IOT_ELEMENT IOT_ELEMENT IOT_END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    /* PE-OPT-USIM may follow PE-IoT (TCA test case 8.2.13.4). */
    install(IOT_HEADER IOT_ELEMENT "B4{ A0{ 81 01 06 } 81 07 67 81 0F 01 02 05 02 } " IOT_END);
    ended(URDOS_PE_OK);
    /* iotOptions: one pix of 7 to 11 octets, under its tag, and nothing else. */
    install("A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} A9{ 80 06 10 02 FF FF FF FF } } " IOT_ELEMENT IOT_END);
    ended(URDOS_PE_BAD_VALUES);
    install("A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} A9{ 80 0C 10 02 FF FF FF FF 89 00 00 01 00 00 } } " IOT_ELEMENT IOT_END);
    ended(URDOS_PE_BAD_VALUES);
    install("A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} A9{} } " IOT_ELEMENT IOT_END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} A9{ 81 07 " IOT_PIX " } } " IOT_ELEMENT IOT_END);
    ended(URDOS_PE_INVALID_PARAMETER);
    install("A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} A9{ 80 07 " IOT_PIX " 80 07 " IOT_PIX " } } " IOT_ELEMENT IOT_END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install("A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} 89 00 } " IOT_ELEMENT IOT_END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
}

/* ---- PE-EAP and PE-SSIM ---- */

#define BEFORE_APPLICATIONS PKG_SMALL_HEADER PKG_SMALL_MF PKG_SMALL_PUK PKG_SMALL_PIN_MF
#define AFTER_USIM BEFORE_APPLICATIONS PKG_SMALL_GFM PKG_SMALL_USIM PKG_SMALL_PIN_USIM PKG_SMALL_AKA

static void test_eap(void)
{
    static const uint8_t usim_aid[] = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x87u, 0x10u, 0x02u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x89u, 0x00u, 0x00u, 0x01u, 0x00u };
    urdos_node df;
    urdos_file_info info;

    /* DF EAP under the USIM, its identifier given ("Parameters: FID"); EF EAPSTATUS '00' of one octet, high update activity. */
    install(AFTER_USIM "BB{ A0{ 81 01 09 } 81 06 67 81 0F 01 02 0C A2{ A1{ 83 02 5F 50 C6 03 01 81 0A } } A4{} } " PKG_SMALL_END);
    ended(URDOS_PE_OK);
    df = urdos_fs_child(&fs, adf_named(usim_aid, sizeof(usim_aid)), 0x5F50u);
    CHECK(urdos_fs_info(&fs, df, &info) && info.kind == URDOS_FILE_DF);
    CHECK(urdos_fs_info(&fs, urdos_fs_child(&fs, df, 0x4F02u), &info) && info.size == 1u && info.special == 0x80u);
    CHECK(content_is(urdos_fs_child(&fs, df, 0x4F02u), 0u, "00"));
    CHECK(urdos_fs_child(&fs, df, 0x4F01u) == URDOS_NODE_NONE);
    /* EF EAPKEYS and EF CurID with the sizes the table leaves to the profile. */
    install(AFTER_USIM "BB{ A0{ 81 01 09 } 81 06 67 81 0F 01 02 0C A2{ A1{ 83 02 5F 50 C6 03 01 81 0A } } A3{ A1{ 80 01 40 } } A4{} "
            "A7{ A1{ 80 01 10 } } } " PKG_SMALL_END);
    ended(URDOS_PE_OK);
    df = urdos_fs_child(&fs, adf_named(usim_aid, sizeof(usim_aid)), 0x5F50u);
    CHECK(urdos_fs_info(&fs, urdos_fs_child(&fs, df, 0x4F01u), &info) && info.size == 0x40u);
    CHECK(content_is(urdos_fs_child(&fs, df, 0x4F20u), 0u, "FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF"));
    /* No identifier: the file creation fails; EF EAPSTATUS is no OPTIONAL member; no ADF before it. */
    install(AFTER_USIM "BB{ A0{ 81 01 09 } 81 06 67 81 0F 01 02 0C A2{ A1{ C6 03 01 81 0A } } A4{} } " PKG_SMALL_END);
    ended(URDOS_PE_BAD_VALUES);
    install(AFTER_USIM "BB{ A0{ 81 01 09 } 81 06 67 81 0F 01 02 0C A2{ A1{ 83 02 5F 50 C6 03 01 81 0A } } } " PKG_SMALL_END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(BEFORE_APPLICATIONS "BB{ A0{ 81 01 09 } 81 06 67 81 0F 01 02 0C A2{ A1{ 83 02 5F 50 C6 02 01 0A } } A4{} } " PKG_SMALL_END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
}

#define SSIM_AID "A0 00 00 00 87 10 0C FF 33 FF 01 89 00 00 01 00"
#define SSIM_ELEMENT                                                                                                  \
    "BF22{ A0{ 80 00 81 01 09 } 81 06 67 81 0F 01 02 13 A2{ A1{ 83 02 7F F5 84 10 " SSIM_AID " C6 02 01 0A } }"       \
    " A3{ A1{ C7 02 2F 06 } } A4{ A1{ 80 01 12 } 83 12 80 10 30 35 35 35 34 34 34 33 33 33 32 32 32 31 31 31 }"       \
    " A5{ A1{ 80 01 04 } 83 04 AA AA AA AA } A6{ A1{ 80 01 05 } } } "
#define SSIM_AKA_OPEN "A4{ A0{ 81 01 0A } A1{ " PKG_AKA_MILENAGE "} "

static void check_ssim_object(const char *want)
{
    static const uint8_t aid[] = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x87u, 0x10u, 0x0Cu, 0xFFu, 0x33u, 0xFFu, 0x01u, 0x89u, 0x00u, 0x00u, 0x01u, 0x00u };
    urdos_node adf = adf_named(aid, sizeof(aid));
    urdos_object object = urdos_fs_object_find(&fs, URDOS_OBJECT_SSIM_EAP, adf);
    urdos_object_info info;
    uint8_t expected[URDOS_SSIM_EAP_OBJECT_MAX];
    uint8_t have[URDOS_SSIM_EAP_OBJECT_MAX];
    size_t len = pkg_text(want, expected, sizeof(expected));

    CHECK(urdos_ssim_is(&fs, adf));
    CHECK(object != URDOS_OBJECT_NONE && urdos_fs_object_info(&fs, object, &info) && info.size == len);
    CHECK(urdos_fs_object_read(&fs, object, have, (uint16_t)len) && memcmp(have, expected, len) == 0);
    /* The SSIM's AKA object is there beside it, and the SSIM is no USIM. */
    CHECK(urdos_fs_object_find(&fs, URDOS_OBJECT_AKA, adf) != URDOS_OBJECT_NONE);
}

static void test_ssim(void)
{
    static const uint8_t aid[] = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x87u, 0x10u, 0x0Cu, 0xFFu, 0x33u, 0xFFu, 0x01u, 0x89u, 0x00u, 0x00u, 0x01u, 0x00u };
    urdos_file_info info;
    urdos_node adf;

    /* PE-SSIM as TCA test PE PE-SSIM-by-Template-1 has it, then its AKA parameters with ssimParameters. */
    install(BEFORE_APPLICATIONS SSIM_ELEMENT SSIM_AKA_OPEN "A6{ 80 04 57 4C 41 4E A1{ 04 01 01 04 01 02 } } } " PKG_SMALL_END);
    ended(URDOS_PE_OK);
    adf = adf_named(aid, sizeof(aid));
    CHECK(urdos_fs_info(&fs, urdos_fs_child(&fs, adf, 0x6F06u), &info) && info.link == at_path(0x2F06u, 0, 0) && info.sfi == 0x06u);
    CHECK(content_is(urdos_fs_child(&fs, adf, 0x6F01u), 0u, "80 10 30 35 35 35 34 34 34 33 33 33 32 32 32 31 31 31"));
    CHECK(urdos_fs_info(&fs, urdos_fs_child(&fs, adf, 0x6F02u), &info) && info.record_length == 4u && info.record_count == 1u && info.sfi == 0x02u);
    CHECK(content_is(urdos_fs_child(&fs, adf, 0x6F03u), 0u, "FF FF FF FF 00"));
    check_ssim_object("01 02 01 02 04 57 4C 41 4E");
    /* No ssimParameters: the defaults, no networkName and the KDF '01'. */
    install(BEFORE_APPLICATIONS SSIM_ELEMENT SSIM_AKA_OPEN "} " PKG_SMALL_END);
    ended(URDOS_PE_OK);
    check_ssim_object("00 01 01 00");
    /* networkName alone keeps the default KDF; an empty list leaves no KDF to answer with. */
    install(BEFORE_APPLICATIONS SSIM_ELEMENT SSIM_AKA_OPEN "A6{ 80 00 } } " PKG_SMALL_END);
    ended(URDOS_PE_OK);
    check_ssim_object("01 01 01 00");
    install(BEFORE_APPLICATIONS SSIM_ELEMENT SSIM_AKA_OPEN "A6{ A1{} } } " PKG_SMALL_END);
    ended(URDOS_PE_BAD_VALUES);
    /* A KDF of two octets, nine KDFs, a member the type does not have, the members out of order. */
    install(BEFORE_APPLICATIONS SSIM_ELEMENT SSIM_AKA_OPEN "A6{ A1{ 04 02 00 01 } } } " PKG_SMALL_END);
    ended(URDOS_PE_BAD_VALUES);
    install(BEFORE_APPLICATIONS SSIM_ELEMENT SSIM_AKA_OPEN "A6{ A1{ 04 01 01 04 01 02 04 01 03 04 01 04 04 01 05 04 01 06 04 01 07 04 01 08 04 01 09 } } } " PKG_SMALL_END);
    ended(URDOS_PE_BAD_VALUES);
    install(BEFORE_APPLICATIONS SSIM_ELEMENT SSIM_AKA_OPEN "A6{ 82 01 00 } } " PKG_SMALL_END);
    ended(URDOS_PE_INVALID_PARAMETER);
    install(BEFORE_APPLICATIONS SSIM_ELEMENT SSIM_AKA_OPEN "A6{ A1{ 04 01 01 } 80 01 41 } } " PKG_SMALL_END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    /* PE-SSIM's members are none of them OPTIONAL; before the MF it has nowhere to go. */
    install(BEFORE_APPLICATIONS "BF22{ A0{ 80 00 81 01 09 } 81 06 67 81 0F 01 02 13 A2{ A1{ 83 02 7F F5 84 10 " SSIM_AID " C6 02 01 0A } } } "
            PKG_SMALL_END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(PKG_SMALL_HEADER SSIM_ELEMENT PKG_SMALL_END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    /* PE-SSIM-EAPTLSParameters: EAP-TLS 1.3 is not this card's; a warning, or the end when mandated. */
    install(BEFORE_APPLICATIONS SSIM_ELEMENT "AB{ A0{ 81 01 0B } A1{} A3{} 84 01 00 } " PKG_SMALL_END);
    ended(URDOS_PE_OK);
    CHECK_EQ_U(report.status[0].status, URDOS_PE_PE_NOT_SUPPORTED);
    install(BEFORE_APPLICATIONS SSIM_ELEMENT "AB{ A0{ 80 00 81 01 0B } A1{} A3{} 84 01 00 } " PKG_SMALL_END);
    ended(URDOS_PE_PE_NOT_SUPPORTED);
}

/* ---- PE-NonStandard, the header's connectivity parameters, the EF the card ignores, Annex H's SFIs, the universal PIN ---- */

static void test_others(void)
{
    const uint8_t *data = NULL;
    size_t len = 0;
    urdos_file_info info;

    /* PE-NonStandard as TCA test PE PE-NonStandard-1 and -2 have it ({ 2 999 1 }): a warning; the end when mandated. */
    install(T_HEADER "A9{ A0{ 81 02 00 97 } 81 03 88 37 01 82 0F 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F } " T_END);
    ended(URDOS_PE_OK);
    CHECK_EQ_U(report.count, 2);
    CHECK_EQ_U(report.status[0].status, URDOS_PE_PE_NOT_SUPPORTED);
    CHECK_EQ_U(report.status[0].identification, 0x97);
    install(T_HEADER "A9{ A0{ 80 00 81 02 00 98 } 81 03 88 37 01 82 01 00 } " T_END);
    ended(URDOS_PE_PE_NOT_SUPPORTED);
    CHECK(report.aborted && report.status[0].identification == 0x98u);
    /* An issuer that is no OBJECT IDENTIFIER, content before the issuer, a constructed member, a tag the type does not have. */
    install(T_HEADER "A9{ A0{ 81 02 00 97 } 81 02 88 B7 82 00 } " T_END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(T_HEADER "A9{ A0{ 81 02 00 97 } 82 00 81 03 88 37 01 } " T_END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT);
    install(T_HEADER "A9{ A0{ 81 02 00 97 } A1{} } " T_END);
    ended(URDOS_PE_INVALID_PARAMETER);
    install(T_HEADER "A9{ A0{ 81 02 00 97 } 83 01 00 } " T_END);
    ended(URDOS_PE_INVALID_PARAMETER);

    /* The connectivity parameters, kept as they stood; none, and some that do not read. */
    install("A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} 87 0E A1 0C 35 01 03 47 07 06 69 6F 74 2E 6E 74 } " T_END);
    ended(URDOS_PE_OK);
    CHECK(urdos_install_connectivity(&installation, &data, &len) && len == 14u && data[0] == 0xA1u && data[13] == 0x74u);
    install(T_HEADER T_END);
    CHECK(!urdos_install_connectivity(&installation, &data, &len));
    install("A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} 87 05 A1 03 B5 01 03 } " T_END); /* CR bit set */
    ended(URDOS_PE_BAD_VALUES);
    install("A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} 87 06 A1 04 35 05 03 03 } " T_END); /* a TLV past its end */
    ended(URDOS_PE_BAD_VALUES);
    install("A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} 87 04 A1 03 35 01 } " T_END); /* cut */
    ended(URDOS_PE_BAD_VALUES);
    install("A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} 87 06 A1 04 7F 81 00 00 } " T_END);
    ended(URDOS_PE_BAD_VALUES);
    install("A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} 87 06 A1 04 7F 01 02 00 } " T_END);
    ended(URDOS_PE_OK);

    /* SGP.22 v2.7 clause 3.4.3: EF ENV-CLASSES '2F07' under the MF is not made, nothing said; elsewhere it is a file like any. */
    install(BEFORE_APPLICATIONS "A1{ A0{ 81 01 04 } A1{ 30{ 62{ 82 02 41 21 83 02 2F 07 8B 03 2F 06 01 80 01 04 } 81 04 01 02 03 04 "
                                "62{ 82 02 41 21 83 02 2F 09 8B 03 2F 06 01 80 01 04 } } } } " PKG_SMALL_END);
    ended(URDOS_PE_OK);
    CHECK_EQ_U(report.count, 1);
    CHECK(at_path(0x2F07u, 0, 0) == URDOS_NODE_NONE && at_path(0x2F09u, 0, 0) != URDOS_NODE_NONE);
    install(BEFORE_APPLICATIONS "A1{ A0{ 81 01 04 } A1{ 30{ 62{ 82 02 78 21 83 02 7F 30 8B 03 2F 06 01 C6 02 01 0A } "
                                "62{ 82 02 41 21 83 02 2F 07 8B 03 2F 06 01 80 01 04 } } } } " PKG_SMALL_END);
    ended(URDOS_PE_OK);
    CHECK(at_path(0x7F30u, 0x2F07u, 0) != URDOS_NODE_NONE);

    /* TS 31.102 Annex H: EF ACM '1C' (from the FID it would be '19'; an explicit '05' too); no SFI stays none. */
    install(AFTER_USIM "A1{ A0{ 81 01 0B } A1{ 30{ 80 02 7F F1 62{ 82 04 46 21 00 03 83 02 6F 39 8B 01 01 80 01 03 } } } } " PKG_SMALL_END);
    ended(URDOS_PE_OK);
    {
        static const uint8_t usim_aid[] = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x87u, 0x10u, 0x02u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x89u, 0x00u, 0x00u, 0x01u, 0x00u };
        urdos_node usim = adf_named(usim_aid, sizeof(usim_aid));

        CHECK(urdos_fs_info(&fs, urdos_fs_child(&fs, usim, 0x6F39u), &info) && info.sfi_mode == URDOS_SFI_EXPLICIT && info.sfi == 0x1Cu);
        install(AFTER_USIM "A1{ A0{ 81 01 0B } A1{ 30{ 80 02 7F F1 62{ 82 04 46 21 00 03 83 02 6F 39 8B 01 01 80 01 03 88 01 28 } } } } " PKG_SMALL_END);
        ended(URDOS_PE_OK);
        CHECK(urdos_fs_info(&fs, urdos_fs_child(&fs, adf_named(usim_aid, sizeof(usim_aid)), 0x6F39u), &info) && info.sfi == 0x1Cu);
        install(AFTER_USIM "A1{ A0{ 81 01 0B } A1{ 30{ 80 02 7F F1 62{ 82 04 46 21 00 03 83 02 6F 39 8B 01 01 80 01 03 88 00 } } } } " PKG_SMALL_END);
        ended(URDOS_PE_OK);
        CHECK(urdos_fs_info(&fs, urdos_fs_child(&fs, adf_named(usim_aid, sizeof(usim_aid)), 0x6F39u), &info) && info.sfi_mode == URDOS_SFI_NONE);
        /* EF URSP '0B' in the USIM's DF 5GS. */
        install(AFTER_USIM "A1{ A0{ 81 01 0B } A1{ 30{ 80 02 7F F1 62{ 82 02 78 21 83 02 5F C0 8B 01 01 C6 03 01 81 0A } "
                           "62{ 82 02 79 21 83 02 4F 0B 8B 01 01 80 01 20 88 01 18 } } } } " PKG_SMALL_END);
        ended(URDOS_PE_OK);
        CHECK(urdos_fs_info(&fs, urdos_fs_child(&fs, urdos_fs_child(&fs, adf_named(usim_aid, sizeof(usim_aid)), 0x5FC0u), 0x4F0Bu), &info) &&
              info.sfi_mode == URDOS_SFI_EXPLICIT && info.sfi == 0x0Bu);
    }
    /* EF V2XP_PC5 '06' and EF V2XP_Uu '07' in DF TELECOM's DF V2X; the same identifiers elsewhere keep their own. */
    install(BEFORE_APPLICATIONS "A1{ A0{ 81 01 04 } A1{ 30{ 62{ 82 02 78 21 83 02 7F 10 8B 03 2F 06 01 C6 02 01 0A } "
                                "62{ 82 02 78 21 83 02 5F 3E 8B 03 2F 06 01 C6 02 01 0A } "
                                "62{ 82 02 41 21 83 02 4F 03 8B 03 2F 06 01 80 01 04 } 62{ 82 02 41 21 83 02 4F 04 8B 03 2F 06 01 80 01 04 } "
                                "80 02 7F 10 62{ 82 02 78 21 83 02 5F 3F 8B 03 2F 06 01 C6 02 01 0A } "
                                "62{ 82 02 41 21 83 02 4F 03 8B 03 2F 06 01 80 01 04 } } } } " PKG_SMALL_END);
    ended(URDOS_PE_OK);
    CHECK(urdos_fs_info(&fs, at_path(0x7F10u, 0x5F3Eu, 0x4F03u), &info) && info.sfi_mode == URDOS_SFI_EXPLICIT && info.sfi == 0x06u);
    CHECK(urdos_fs_info(&fs, at_path(0x7F10u, 0x5F3Eu, 0x4F04u), &info) && info.sfi_mode == URDOS_SFI_EXPLICIT && info.sfi == 0x07u);
    CHECK(urdos_fs_info(&fs, at_path(0x7F10u, 0x5F3Fu, 0x4F03u), &info) && info.sfi_mode == URDOS_SFI_FROM_FID);

    /*
     * Every value of the LCSI octet (TS 102 221 v18.4 Table 11.7b): the states a file can be made in are taken and the
     * file is made in it, a terminated one too; '00', '01', RFU and proprietary values are bad-values.
     */
    for (unsigned lcs = 0; lcs <= 255u; lcs++) {
        char text[1024];
        bool taken = lcs == 0x03u || (lcs >= 0x04u && lcs <= 0x07u) || (lcs >= 0x0Cu && lcs <= 0x0Fu);

        (void)snprintf(text, sizeof(text), "%s A1{ A0{ 81 01 04 } A1{ 30{ 62{ 82 02 41 21 83 02 2F 09 8A 01 %02X 8B 03 2F 06 01 80 01 04 } } } } %s",
                       BEFORE_APPLICATIONS, lcs, PKG_SMALL_END);
        install(text);
        ended(taken ? URDOS_PE_OK : URDOS_PE_BAD_VALUES);
        if (taken) {
            CHECK(urdos_fs_info(&fs, at_path(0x2F09u, 0, 0), &info) && info.lcs == lcs);
        }
    }
    /* A directory that names the universal PIN '11', which no PE makes, is pin-code-missing. */
    install(BEFORE_APPLICATIONS "A1{ A0{ 81 01 04 } A1{ 30{ 62{ 82 02 78 21 83 02 7F 30 8B 03 2F 06 01 C6 03 01 11 0A } } } } " PKG_SMALL_END);
    ended(URDOS_PE_PIN_CODE_MISSING);
    CHECK(report.status[0].identified && report.status[0].identification == 4u);
}

/*
 * TCA test specification v3.4 option O_ERROR_FOR_PE_APPLICATION_BEFORE PE_SECURITYDOMAIN (Table 1, item 22): "The eUICC
 * reports error status and aborts the installation when profile with PE-Application before PE-SecurityDomain is
 * loaded" (test case 8.2.1.3: a status in [1...11] with the PE's identification and an offset, profileInstallationAborted).
 * TCA v3.4.1 clause 8.7.1: "This PE shall be used after the security domain to which the application instance is
 * associated to is created": core/src/pkg_app.c refuses the load block before any domain is read (invalid-parameter).
 * The installation is given the runtime a download gives it; nothing of it is reached before that refusal.
 */
static void test_application_before_domain(void)
{
    static uint8_t package[4096];
    static uint8_t platform_stand_in;
    static uint8_t runtime_stand_in;
    size_t len = pkg_text(PKG_SMALL_HEADER PKG_SMALL_MF PKG_SMALL_PUK PKG_SMALL_PIN_MF
                          "A8{ A0{ 81 01 20 } A1{ 4F 07 A0 00 00 01 51 00 00 C4 04 01 00 01 00 } } " PKG_SMALL_END,
                          package, sizeof(package));

    CHECK(len > 0u);
    memcpy(memory, empty_image, sizeof(memory));
    CHECK_EQ_U(urdos_fs_mount(&fs, &plain), URDOS_FS_OK);
    urdos_install_begin_in_place(&installation, &fs);
    installation.apps.platform = (struct urdos_platform *)(void *)&platform_stand_in;
    installation.apps.rt = (urdos_applet_rt *)(void *)&runtime_stand_in;
    (void)urdos_install_feed(&installation, package, len);
    installed = urdos_install_finish(&installation);
    report = *urdos_install_result(&installation);
    ended(URDOS_PE_INVALID_PARAMETER);
    CHECK(report.aborted && report.status[0].identified && report.status[0].identification == 0x20u && report.status[0].with_offset);
    CHECK(report.status[0].status >= 1u && report.status[0].status <= 11u);
    /* Without a runtime (the image tool's installation) the same element ends it too: runtime-not-supported, "should be aborted". */
    install(PKG_SMALL_HEADER PKG_SMALL_MF PKG_SMALL_PUK PKG_SMALL_PIN_MF "A8{ A0{ 81 01 20 } A1{ 4F 07 A0 00 00 01 51 00 00 C4 04 01 00 01 00 } } "
            PKG_SMALL_END);
    ended(URDOS_PE_RUNTIME_NOT_SUPPORTED);
    /* UX-97: a header that mandates javacard: the package installs without an application, and ends at one, not mandated too. */
#define T_JAVACARD "A0{ 80 01 02 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{ 81 00 84 00 8B 00 } A6{ 06 06 67 81 0F 01 02 01 06 06 67 81 0F 01 02 04 } } "
    install(T_JAVACARD PKG_SMALL_MF PKG_SMALL_PUK PKG_SMALL_PIN_MF PKG_SMALL_END);
    ended(URDOS_PE_OK);
    install(T_JAVACARD PKG_SMALL_MF PKG_SMALL_PUK PKG_SMALL_PIN_MF "A8{ A0{ 81 01 20 } A1{ 4F 07 A0 00 00 01 51 00 00 C4 04 01 00 01 00 } } " PKG_SMALL_END);
    ended(URDOS_PE_RUNTIME_NOT_SUPPORTED);
    CHECK(report.aborted && report.status[0].identified && report.status[0].identification == 0x20u);
}

void test_pkg_t20(void)
{
    urdos_fs empty;

    memset(memory, 0, sizeof(memory));
    CHECK_EQ_U(urdos_fs_format(&empty, &plain, 96, 24, 24), URDOS_FS_OK);
    memcpy(empty_image, memory, sizeof(memory));
    test_every_warning();
    test_iot();
    test_eap();
    test_ssim();
    test_others();
    test_application_before_domain();
}
