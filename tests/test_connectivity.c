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
 * UrdOS tests: a profile's Connectivity Parameters (urdos/connectivity.h). Table 3 of SGP.32 v1.3 clause
 * 2.4.4 row by row, the DGI '3A07' of ES6 ConnectivityParametersUpdateByOperator (clause 5.4.1), the
 * ProfileHeader's value (TCA v3.4.1 clause 8.3 with SGP.02 v4.2 Table 93), ES10b.GetConnectivityParameters
 * (clause 5.9.24) on the card with and without them, and the parameters gone with their profile.
 */
#include <string.h>

#include "check.h"
#include "pkg_text.h"
#include "sd_metadata.h"
#include "support.h"
#include "urdos/connectivity.h"
#include "urdos/package.h"
#include "urdos/platform.h"
#include "urdos/scp03.h"

#define ISD_R "A0000005591010FFFFFFFF8900000100"
/* TERMINAL CAPABILITY with an IPAd: tag '84', b1 (SGP.32 v1.3 clause 3.8.2). */
#define DECLARE_IPAD "80AA000005A903840101"

/* One parameter set of Table 3 whole: a bearer (packet data, TS 31.111 clause 8.52.2), an APN, a login, a password. */
#define BEARER "3503020000"
#define NAN "4709" "0361706E" "0474657374"
#define LOGIN "0D050475736572"
#define PASSWORD "0D050470617373"
#define PARAMS BEARER NAN LOGIN PASSWORD

static size_t bytes(const char *hex, uint8_t *b, size_t cap)
{
    return hex_bytes(hex, b, cap);
}

static bool valid(const char *hex)
{
    uint8_t b[512];
    size_t n = bytes(hex, b, sizeof(b));

    return urdos_connectivity_valid(b, n);
}

/* Table 3 enumerated: each row alone, each with its CR bit set, each twice, the rows out of order. */
static void test_table(void)
{
    static const struct {
        const char *alone;
        const char *cr_set;
    } rows[URDOS_CONNECTIVITY_ROWS] = {
        { BEARER, "B503020000" },
        { NAN, "C709" "0361706E" "0474657374" },
        { LOGIN, "8D050475736572" },
        { PASSWORD, "8D050470617373" },
    };
    static const uint8_t tags[URDOS_CONNECTIVITY_ROWS] = {
#define T(name, tag) (uint8_t)(tag),
        URDOS_CONNECTIVITY_TABLE(T)
#undef T
    };
    char text[128];
    unsigned i;

    /* The table as the header has it, against the page: '35', '47', '0D', '0D' (TS 101 220 v19 Table 7.23). */
    CHECK(tags[0] == 0x35u && tags[1] == 0x47u && tags[2] == 0x0Du && tags[3] == 0x0Du);
    CHECK_EQ_U(URDOS_CONNECTIVITY_ROWS, 4u);
    for (i = 0u; i < URDOS_CONNECTIVITY_ROWS; i++) {
        CHECK(valid(rows[i].alone));
        CHECK(!valid(rows[i].cr_set));
    }
    CHECK(valid(PARAMS));
    CHECK(valid(BEARER LOGIN));
    CHECK(valid(NAN LOGIN PASSWORD));
    /* Twice, or out of order: a third Text string, a bearer after the APN. */
    CHECK(!valid(BEARER BEARER));
    CHECK(!valid(NAN NAN));
    CHECK(!valid(LOGIN PASSWORD PASSWORD));
    CHECK(!valid(NAN BEARER));
    CHECK(!valid(LOGIN NAN));
    /* A tag the table has not: Channel data '36', the three-octet format '7F', no tag at all '00'. */
    CHECK(!valid("360100"));
    CHECK(!valid("7F0001020000"));
    CHECK(!valid("000100"));
    /* Nothing is no parameter and valid; one octet, a cut header, an empty value, an over-claiming length are not. */
    CHECK(valid(""));
    CHECK(!valid("35"));
    CHECK(!valid("3500"));
    CHECK(!valid("350302"));
    CHECK(!valid("3581"));
    /* The two-octet length: '81' with '80' to 'FF'; '81 7F' is not the shortest form. */
    (void)strcpy(text, "4781800");
    CHECK(!valid(text));
    CHECK(!valid("47817F00"));
    {
        char longer[600];
        size_t at = 0u;

        at += (size_t)snprintf(&longer[at], sizeof(longer) - at, "478180");
        for (i = 0u; i < 0x80u; i++) {
            at += (size_t)snprintf(&longer[at], sizeof(longer) - at, "61");
        }
        CHECK(valid(longer));
        /* Past the card's 255 octets. */
        at = 0u;
        at += (size_t)snprintf(&longer[at], sizeof(longer) - at, "4781FD");
        for (i = 0u; i < 0xFDu; i++) {
            at += (size_t)snprintf(&longer[at], sizeof(longer) - at, "61");
        }
        CHECK(!valid(longer));
    }
}

static bool parsed(const char *hex, bool legacy, const char *want)
{
    uint8_t b[512];
    uint8_t w[512];
    size_t n = bytes(hex, b, sizeof(b));
    size_t wn = (want != NULL) ? bytes(want, w, sizeof(w)) : 0u;
    const uint8_t *params = NULL;
    size_t len = 0u;

    if (!urdos_connectivity_parse(b, n, legacy, &params, &len)) {
        return want == NULL;
    }
    return want != NULL && len == wn && (len == 0u ? params == NULL : memcmp(params, w, len) == 0);
}

/* The outer TLVs: SGP.32 Table 2 ('A1' alone) and SGP.02 v4.2 Table 93 ('A0', 'A1', 'A2', the first 'A1' used). */
static void test_outer(void)
{
    CHECK(parsed("A11E" PARAMS, false, PARAMS));
    CHECK(parsed("", false, ""));
    CHECK(parsed("", true, ""));
    CHECK(!parsed("A0020601" "A11E" PARAMS, false, ""));
    CHECK(parsed("A003060100" "A11E" PARAMS "A2023501", true, PARAMS));
    CHECK(parsed("A105" BEARER "A11E" PARAMS, true, BEARER));
    CHECK(!parsed("A105" BEARER "A105" BEARER, false, ""));
    /* An 'A1' whose content Table 3 refuses, another tag, one octet, a cut header, an over-claiming length. */
    CHECK(!parsed("A105B503020000", true, ""));
    CHECK(!parsed("A3020000", true, ""));
    CHECK(!parsed("A1", false, ""));
    CHECK(!parsed("A181", false, ""));
    CHECK(!parsed("A1153503020000", false, ""));
}

static uint16_t enabled_slot(void)
{
    uint16_t slot = URDOS_SLOT_NONE;
    bool enabled = false;

    CHECK(urdos_platform_current(test_card_platform(), &slot, &enabled) && enabled);
    return slot;
}

static bool kept(uint16_t slot, const char *want)
{
    uint8_t b[URDOS_CONNECTIVITY_MAX];
    uint8_t w[URDOS_CONNECTIVITY_MAX];
    size_t len = 0u;
    size_t wn = bytes(want, w, sizeof(w));

    if (!urdos_connectivity_load(test_card_platform(), slot, b, sizeof(b), &len)) {
        return wn == 0u;
    }
    return len == wn && memcmp(b, w, len) == 0;
}

static unsigned update(uint16_t slot, const char *hex)
{
    uint8_t b[600];
    size_t n = bytes(hex, b, sizeof(b));
    unsigned sw;

    test_work_begins();
    sw = urdos_connectivity_update(test_card_platform(), slot, b, n);
    test_work_ends();
    return sw;
}

/* ES6 ConnectivityParametersUpdateByOperator's data field: DGI '3A07' with Table 2 (SGP.32 v1.3 clause 5.4.1). */
static void test_update(void)
{
    uint16_t slot;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    slot = enabled_slot();
    CHECK(kept(slot, ""));
    CHECK_EQ_U(update(slot, "3A0720" "A11E" PARAMS), 0x9000u);
    CHECK(kept(slot, PARAMS));
    /* Replaced whole: a bearer alone. */
    CHECK_EQ_U(update(slot, "3A0707" "A105" BEARER), 0x9000u);
    CHECK(kept(slot, BEARER));
    /* The three-octet length for 255 or more only (GPCS v2.4 clause 11.1.12), a length that does not end the data, another DGI. */
    CHECK_EQ_U(update(slot, "3A07FF0007" "A105" BEARER), 0x6A80u);
    CHECK_EQ_U(update(slot, "3A0708" "A105" BEARER), 0x6A80u);
    CHECK_EQ_U(update(slot, "3A0706" "A105" BEARER), 0x6A80u);
    CHECK_EQ_U(update(slot, "3A0807" "A105" BEARER), 0x6A88u);
    CHECK_EQ_U(update(slot, "3A0707" "A105B503020000"), 0x6A80u);
    CHECK_EQ_U(update(slot, "3A0707" "A0050601000000"), 0x6A80u);
    /* Nothing, one octet, a cut header. */
    CHECK_EQ_U(update(slot, ""), 0x6A80u);
    CHECK_EQ_U(update(slot, "3A"), 0x6A80u);
    CHECK_EQ_U(update(slot, "3A07"), 0x6A80u);
    CHECK(kept(slot, BEARER));
    /* A '3A07' with no 'A1' removes them. */
    CHECK_EQ_U(update(slot, "3A0700"), 0x9000u);
    CHECK(kept(slot, ""));
    /* A slot with no profile. */
    CHECK_EQ_U(update(5u, "3A0707" "A105" BEARER), 0x6581u);
}

/* ---- A100: ES6 ConnectivityParametersUpdateByOperator through the MNO-SD (SGP.32 v1.3 clause 5.4.1) ---- */

/* SGP.23 v1.16 page 844, INSTALL_PERSO_RES_ISDP: '00' '00', '10' and the reserved ISD-P AID, '00' '00' '00'. */
#define INSTALL_PERSO "000010" "A0000005591010FFFFFFFF8900000F00" "000000"

static unsigned es6_command(bool install, uint8_t p1, uint8_t p2, const char *hex)
{
    static uint8_t data[512];
    static uint8_t buf[URDOS_RESPONSE_MAX];
    urdos_sd_call call;
    urdos_command cmd;
    urdos_response resp;
    size_t n = bytes(hex, data, sizeof(data));
    urdos_sw sw;

    memset(&call, 0, sizeof(call));
    call.transport = URDOS_SD_BY_SCP80;
    call.key_version = 0x02u;
    call.level = (uint8_t)(URDOS_SCP03_AUTHENTICATED | URDOS_SCP03_C_MAC);
    call.response_room = 255u;
    memset(&cmd, 0, sizeof(cmd));
    cmd.cla = 0x80u;
    cmd.ins = install ? 0xE6u : 0xE2u;
    cmd.p1 = p1;
    cmd.p2 = p2;
    cmd.has_p3 = true;
    cmd.p3 = (uint8_t)n;
    cmd.data = (n > 0u) ? data : NULL;
    cmd.data_len = (uint16_t)n;
    resp.buf = buf;
    resp.len = 0u;
    test_work_begins();
    sw = install ? urdos_sd_install_personalisation(&card, &call, &cmd, &resp) : urdos_sd_store_data(&card, &call, &cmd, &resp);
    test_work_ends();
    return sw;
}

/* INSTALL [for personalisation] of the ISD-P, then one STORE DATA: its status. */
static unsigned es6_store(uint8_t p1, uint8_t p2, const char *hex)
{
    if (es6_command(true, 0x20u, 0x00u, INSTALL_PERSO) != 0x9000u) {
        return 0u;
    }
    return es6_command(false, p1, p2, hex);
}

static void test_es6(void)
{
    uint16_t slot;

    /* The image with a profile's MNO-SD (tests/test_sd_metadata.c's). */
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_RFM);
    slot = enabled_slot();
    CHECK_EQ_U(run_hex(DECLARE_IPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    /* P1 '88', P2 '00': the enabled profile's parameters, which GetConnectivityParameters then gives. */
    CHECK_EQ_U(es6_store(0x88u, 0x00u, "3A0720" "A11E" PARAMS), 0x9000u);
    CHECK(kept(slot, PARAMS) && !urdos_sd_personalising(&card));
    CHECK_EQ_U(run_hex("80E29100" "03" "BF5F00"), 0x6125u);
    CHECK(run_hex("00C0000025") == 0x9000u && data_is("BF5F22" "A020" "811E" PARAMS));
    /* Replaced whole, then the refusals of connectivity.c through the route: another DGI, a length that does not end the data. */
    CHECK_EQ_U(es6_store(0x88u, 0x00u, "3A0707" "A105" BEARER), 0x9000u);
    CHECK(kept(slot, BEARER));
    CHECK_EQ_U(es6_store(0x88u, 0x00u, "3A0807" "A105" BEARER), 0x6A88u);
    CHECK_EQ_U(es6_store(0x88u, 0x00u, "3A0708" "A105" BEARER), 0x6A80u);
    /* Table 11: the one block, P2 '00'; '08' (more blocks) is no row of it; a '88' behind UpdateMetadata's first block. */
    CHECK_EQ_U(es6_store(0x88u, 0x01u, "3A0720" "A11E" PARAMS), 0x6A86u);
    CHECK_EQ_U(es6_store(0x08u, 0x00u, "3A0720" "A11E" PARAMS), 0x6A86u);
    CHECK_EQ_U(es6_store(0x10u, 0x00u, "BF2A"), 0x9000u);
    CHECK(urdos_sd_personalising(&card));
    CHECK_EQ_U(es6_command(false, 0x88u, 0x01u, "3A0720" "A11E" PARAMS), 0x6A86u);
    CHECK(!urdos_sd_personalising(&card));
    CHECK(kept(slot, BEARER));
    /* A '3A07' with nothing in it removes them: GetConnectivityParameters' parametersNotAvailable again. */
    CHECK_EQ_U(es6_store(0x88u, 0x00u, "3A0700"), 0x9000u);
    CHECK(kept(slot, ""));
    CHECK_EQ_U(run_hex("80E29100" "03" "BF5F00"), 0x6106u);
    CHECK(run_hex("00C0000006") == 0x9000u && data_is("BF5F03810101"));
}

/* GetConnectivityParameters ('BF5F') on the card: parametersNotAvailable, then httpParams of the enabled profile. */
static void test_function(void)
{
    uint16_t slot;
    uint16_t other;

    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    slot = enabled_slot();
    other = (slot == 0u) ? TEST_SLOT_SECOND : 0u;
    CHECK_EQ_U(run_hex(DECLARE_IPAD), 0x9000u);
    CHECK_EQ_U(run_hex("00A4040010" ISD_R), 0x6127u);
    CHECK_EQ_U(run_hex("80E29100" "03" "BF5F00"), 0x6106u);
    CHECK(run_hex("00C0000006") == 0x9000u && data_is("BF5F03810101"));
    /* The disabled profile's parameters are not the enabled one's. */
    CHECK_EQ_U(update(other, "3A0720" "A11E" PARAMS), 0x9000u);
    CHECK_EQ_U(run_hex("80E29100" "03" "BF5F00"), 0x6106u);
    CHECK(run_hex("00C0000006") == 0x9000u && data_is("BF5F03810101"));
    CHECK_EQ_U(update(slot, "3A0720" "A11E" PARAMS), 0x9000u);
    CHECK_EQ_U(run_hex("80E29100" "03" "BF5F00"), 0x6125u);
    CHECK(run_hex("00C0000025") == 0x9000u && data_is("BF5F22" "A020" "811E" PARAMS));
    /* A member behind the type's last (none) is passed over as the codec does for every request (urdos/eim_codec.h); a request cut is none. */
    CHECK_EQ_U(run_hex("80E29100" "06" "BF5F03800100"), 0x6125u);
    CHECK(run_hex("00C0000025") == 0x9000u && data_is("BF5F22" "A020" "811E" PARAMS));
    CHECK_EQ_U(run_hex("80E29100" "02" "BF5F"), 0x6A80u);
    /* The parameters go with their profile: dropped in a transaction, its file is gone. */
    test_work_begins();
    CHECK_EQ_U(urdos_platform_profile_drop(test_card_platform(), other), URDOS_PLATFORM_OK);
    test_work_ends();
    CHECK(!urdos_platform_file_size(test_card_platform(), URDOS_CONNECTIVITY_FILE(other), &(uint32_t){ 0u }));
    CHECK(kept(slot, PARAMS));
    /* Without the IPAd's declaration the function is not opened (clause 3.8.2). */
    CHECK_EQ_U(run_hex("80AA000005A903830107"), 0x9000u);
    CHECK_EQ_U(run_hex("80E29100" "03" "BF5F00"), 0x6985u);
}

/*
 * SGP.32 v1.3 clause 2.4.4: the ProfileHeader's connectivityParameters, gathered whole by
 * header_connectivity (core/src/pkg_install.c), are kept for the slot being installed on the card's platform
 * (urdos_connectivity_from_header): the 'A1''s content is what urdos_connectivity_load reads back, which
 * GetConnectivityParameters answers. A header whose 'A1' does not read is refused before anything is kept;
 * without a platform (the image tool's installation) the value is kept for urdos_install_connectivity alone.
 */
static uint8_t inst_memory[65536];
static uint8_t inst_empty[sizeof(inst_memory)];

static bool inst_read(void *ctx, uint32_t at, uint8_t *into, size_t len)
{
    (void)ctx;
    if (at > sizeof(inst_memory) || len > sizeof(inst_memory) - at) {
        return false;
    }
    memcpy(into, &inst_memory[at], len);
    return true;
}

static bool inst_write(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    (void)ctx;
    if (at > sizeof(inst_memory) || len > sizeof(inst_memory) - at) {
        return false;
    }
    memcpy(&inst_memory[at], data, len);
    return true;
}

static const urdos_storage inst_storage = { NULL, sizeof(inst_memory), inst_read, inst_write, NULL, NULL, NULL, NULL, NULL };
static urdos_fs inst_fs;
static urdos_install inst;

/* The installation of `text` on a file system of its own, the card's platform and `slot` given (NULL: none); its last status. */
static unsigned install_header(const char *text, struct urdos_platform *platform, uint16_t slot)
{
    uint8_t package[512];
    size_t len = pkg_text(text, package, sizeof(package));
    const urdos_install_report *report;

    CHECK(len > 0u);
    memcpy(inst_memory, inst_empty, sizeof(inst_memory));
    CHECK_EQ_U(urdos_fs_mount(&inst_fs, &inst_storage), URDOS_FS_OK);
    urdos_install_begin_in_place(&inst, &inst_fs);
    inst.apps.platform = platform;
    inst.apps.slot = slot;
    test_work_begins();
    (void)urdos_install_feed(&inst, package, len);
    (void)urdos_install_finish(&inst);
    test_work_ends();
    report = urdos_install_result(&inst);
    return (report->count > 0u) ? report->status[report->count - 1u].status : 0xFFFFu;
}

#define HEADER_WITH(params) "A0{ 80 01 03 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{} A6{} " params " } "
#define PACKAGE_END "AA{ A0{ 80 00 81 01 1F } } "

static void test_installed(void)
{
    urdos_fs empty;
    uint8_t got[URDOS_CONNECTIVITY_MAX];
    size_t got_len = 0u;
    const uint8_t *data = NULL;
    size_t len = 0u;

    memset(inst_memory, 0, sizeof(inst_memory));
    CHECK_EQ_U(urdos_fs_format(&empty, &inst_storage, 96, 24, 24), URDOS_FS_OK);
    memcpy(inst_empty, inst_memory, sizeof(inst_memory));
    fresh_on(TEST_ON_SLICE_PAGE, TEST_IMAGE_SECOND_PROFILE);
    CHECK(kept(TEST_SLOT_SECOND, ""));
    CHECK_EQ_U(install_header(HEADER_WITH("87 07 A1 05 35 03 02 00 00") PACKAGE_END, test_card_platform(), TEST_SLOT_SECOND), URDOS_PE_OK);
    CHECK(kept(TEST_SLOT_SECOND, BEARER));
    CHECK(urdos_connectivity_load(test_card_platform(), TEST_SLOT_SECOND, got, sizeof(got), &got_len) && got_len == 5u);
    /* The CR bit set in the bearer description: refused by the installer, and the slot keeps what it had. */
    CHECK_EQ_U(install_header(HEADER_WITH("87 07 A1 05 B5 03 02 00 00") PACKAGE_END, test_card_platform(), TEST_SLOT_SECOND),
               URDOS_PE_BAD_VALUES);
    CHECK(kept(TEST_SLOT_SECOND, BEARER));
    /* SGP.02 v4.2 Table 93 whole, as packages in the field have it: 'A1' and then 'A0', before it, with 'A2', and 'A0' alone. */
    CHECK_EQ_U(install_header(HEADER_WITH("87 10 A1 05 35 03 02 00 00 A0 07 06 02 91 99 81 01 00") PACKAGE_END, test_card_platform(),
                              TEST_SLOT_SECOND), URDOS_PE_OK);
    CHECK(kept(TEST_SLOT_SECOND, BEARER));
    CHECK_EQ_U(install_header(HEADER_WITH("87 10 A0 07 06 02 91 99 81 01 00 A1 05 35 03 02 00 00") PACKAGE_END, NULL, 0u), URDOS_PE_OK);
    CHECK_EQ_U(install_header(HEADER_WITH("87 0B A1 05 35 03 02 00 00 A2 02 35 00") PACKAGE_END, NULL, 0u), URDOS_PE_OK);
    CHECK_EQ_U(install_header(HEADER_WITH("87 04 A0 02 06 00") PACKAGE_END, NULL, 0u), URDOS_PE_OK);
    /* A tag Table 93 does not have, an 'A0' longer than the value, and a CR bit in an 'A1' behind an 'A0'. */
    CHECK_EQ_U(install_header(HEADER_WITH("87 09 A1 05 35 03 02 00 00 A3 00") PACKAGE_END, NULL, 0u), URDOS_PE_BAD_VALUES);
    CHECK_EQ_U(install_header(HEADER_WITH("87 09 A1 05 35 03 02 00 00 A0 05") PACKAGE_END, NULL, 0u), URDOS_PE_BAD_VALUES);
    CHECK_EQ_U(install_header(HEADER_WITH("87 0B A0 02 06 00 A1 05 B5 03 02 00 00") PACKAGE_END, NULL, 0u), URDOS_PE_BAD_VALUES);
    /* No platform: T's own copy alone, the platform's slot unchanged. */
    CHECK_EQ_U(install_header(HEADER_WITH("87 07 A1 05 35 03 02 00 00") PACKAGE_END, NULL, 0u), URDOS_PE_OK);
    CHECK(urdos_install_connectivity(&inst, &data, &len) && len == 7u && data[0] == 0xA1u);
    CHECK(kept(0u, ""));
}

void test_connectivity(void);
void test_connectivity(void)
{
    test_table();
    test_outer();
    test_update();
    test_es6();
    test_function();
    test_installed();
}
