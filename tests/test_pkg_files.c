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
 * UrdOS tests: the elements of a profile package that make files and bring secrets
 * (core/src/pkg_files.c, core/src/pkg_secrets.c). TCA eUICC Profile Package v3.4.1: the
 * templates (clauses 8.3.1 and 8.3.4, Annex A), a template's File as Figure 2 of clause 8.3.2
 * draws it and what a profile may change of it (clause 8.3.3), generic file management (clause
 * 8.3.5), PIN and PUK codes (clauses 8.5.1 and 8.5.2), the parameters of an authentication
 * algorithm (clause 8.4.2), and the status pin-code-missing (clause 8.11).
 *
 * Every case is the small profile of pkg_text.h with one thing changed. Each is installed twice,
 * whole and octet by octet, on a storage whose transaction is real: both have to end the same
 * and leave the same storage, and a refused one has to leave the storage as it found it.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "pkg_text.h"
#include "urdos/aka.h"
#include "urdos/features.h"
#include "urdos/package.h"

/* ---- a storage whose transaction is real ---- */

static uint8_t memory[65536];
static uint8_t shadow[sizeof(memory)];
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

static bool memory_begin(void *ctx)
{
    (void)ctx;
    memcpy(shadow, memory, sizeof(memory));
    return true;
}

static bool memory_commit(void *ctx)
{
    (void)ctx;
    return true;
}

static void memory_abort(void *ctx)
{
    (void)ctx;
    memcpy(memory, shadow, sizeof(memory));
}

static const urdos_storage storage = { NULL, sizeof(memory), memory_read, memory_write, memory_begin, memory_commit, memory_abort, NULL, NULL };
static const urdos_storage plain = { NULL, sizeof(memory), memory_read, memory_write, NULL, NULL, NULL, NULL, NULL };

static void empty_card(uint16_t files, uint16_t secrets, uint16_t objects)
{
    urdos_fs empty;

    memset(memory, 0, sizeof(memory));
    CHECK_EQ_U(urdos_fs_format(&empty, &plain, files, secrets, objects), URDOS_FS_OK);
    memcpy(empty_image, memory, sizeof(memory));
}

/* ---- an installation, whole and octet by octet ---- */

static urdos_fs fs; /* what the last installation left, for the checks */
static urdos_install installation;
static urdos_install_report report;
static bool installed;
static uint8_t response[URDOS_INSTALL_RESPONSE_MAX];
static size_t response_len;

static void run(const uint8_t *package, size_t len, size_t piece)
{
    static urdos_fs card;
    size_t at = 0;
    bool goes_on = true;

    memcpy(memory, empty_image, sizeof(memory));
    CHECK_EQ_U(urdos_fs_mount(&card, &storage), URDOS_FS_OK);
    urdos_install_begin(&installation, &card);
    while (at < len && goes_on) {
        size_t take = (piece == 0u || piece > len - at) ? len - at : piece;

        goes_on = urdos_install_feed(&installation, &package[at], take);
        at += take;
    }
    installed = urdos_install_finish(&installation);
    report = *urdos_install_result(&installation);
    response_len = urdos_install_response(&installation, response, sizeof(response));
}

static size_t package_len;

static void install(const char *text)
{
    static uint8_t package[16384];
    static urdos_install_report whole;
    static uint8_t whole_response[URDOS_INSTALL_RESPONSE_MAX];
    size_t whole_len;
    size_t len = pkg_text(text, package, sizeof(package));
    bool whole_installed;

    CHECK(len > 0u);
    package_len = len;
    run(package, len, 0);
    whole = report;
    whole_installed = installed;
    whole_len = response_len;
    memcpy(whole_response, response, response_len);
    memcpy(after_whole, memory, sizeof(memory));
    run(package, len, 1);
    CHECK(installed == whole_installed);
    CHECK(memcmp(&report, &whole, sizeof(report)) == 0);
    CHECK(response_len == whole_len && memcmp(response, whole_response, whole_len) == 0);
    CHECK(memcmp(memory, after_whole, sizeof(memory)) == 0);
    if (!installed) {
        CHECK(memcmp(memory, empty_image, sizeof(memory)) == 0);
    }
    CHECK_EQ_U(urdos_fs_mount(&fs, &plain), URDOS_FS_OK);
}

/* The installation ended with this status as its last; for a refusal, by the element numbered so (0: not looked at). */
static void ended(unsigned status, unsigned element)
{
    const urdos_pe_status *last;

    CHECK(report.count > 0u);
    if (report.count == 0u) {
        return;
    }
    last = &report.status[report.count - 1u];
    CHECK_EQ_U(last->status, status);
    CHECK(installed == (status == URDOS_PE_OK));
    if (element != 0u) {
        CHECK(last->identified);
        CHECK_EQ_U(last->identification, element);
    }
}

/* A status before the last one: a warning the installation went on after. */
static bool warned(unsigned status, unsigned element)
{
    for (unsigned i = 0; i + 1u < report.count; i++) {
        if (report.status[i].status == status && report.status[i].identified && report.status[i].identification == element) {
            return true;
        }
    }
    return false;
}

/* ---- what the file system holds ---- */

/* A file by its path: '3F00' and file identifiers below it; 'ADF' and 'ADF2' for the first and the second application. */
static urdos_node file(const char *path)
{
    urdos_node node = URDOS_NODE_NONE;

    while (*path != '\0') {
        if (strncmp(path, "ADF", 3) == 0) {
            node = urdos_fs_next_adf(&fs, URDOS_NODE_NONE);
            path += 3;
            if (*path == '2') {
                node = urdos_fs_next_adf(&fs, node);
                path++;
            }
        } else {
            unsigned fid = 0;

            if (sscanf(path, "%4x", &fid) != 1) {
                return URDOS_NODE_NONE;
            }
            node = (node == URDOS_NODE_NONE) ? ((fid == 0x3F00u) ? urdos_fs_mf(&fs) : URDOS_NODE_NONE) : urdos_fs_child(&fs, node, (uint16_t)fid);
            path += 4;
        }
        if (node == URDOS_NODE_NONE) {
            return node;
        }
        if (*path == '/') {
            path++;
        }
    }
    return node;
}

static urdos_file_info info_of(const char *path)
{
    urdos_file_info info;
    urdos_node node = file(path);

    memset(&info, 0, sizeof(info));
    CHECK(node != URDOS_NODE_NONE);
    if (node != URDOS_NODE_NONE) {
        CHECK(urdos_fs_info(&fs, node, &info));
    }
    return info;
}

/* An EF of this size whose content is these octets, then the octet `rest` to its end. */
static bool content_is(const char *path, uint32_t size, const char *hex, uint8_t rest)
{
    static uint8_t want[2048];
    static uint8_t have[2048];
    size_t len = (*hex == '\0') ? 0u : pkg_text(hex, want, sizeof(want));
    urdos_node node = file(path);
    urdos_file_info info;

    if (node == URDOS_NODE_NONE || !urdos_fs_info(&fs, node, &info) || info.size != size || size > sizeof(have) || len > size ||
        !urdos_fs_read(&fs, node, 0, have, size)) {
        return false;
    }
    for (size_t i = len; i < size; i++) {
        want[i] = rest;
    }
    return memcmp(have, want, size) == 0;
}

/* The PIN or PUK of a key reference that was created in the directory of the path. */
static urdos_pin_info secret(uint8_t kind, uint8_t reference, const char *path)
{
    urdos_pin_info pin;
    urdos_node directory = file(path);
    urdos_pin index = urdos_fs_pin_find(&fs, kind, reference, directory);

    memset(&pin, 0, sizeof(pin));
    CHECK(index != URDOS_PIN_NONE);
    if (index != URDOS_PIN_NONE) {
        CHECK(urdos_fs_pin_info(&fs, index, &pin));
        CHECK_EQ_U(pin.context, directory);
    }
    return pin;
}

static bool pin_refs_are(const char *path, const char *hex)
{
    uint8_t want[URDOS_PIN_REFS_MAX];
    uint8_t have[URDOS_PIN_REFS_MAX];
    size_t len = pkg_text(hex, want, sizeof(want));
    urdos_node node = file(path);

    return node != URDOS_NODE_NONE && urdos_fs_pin_refs(&fs, node, have) == len && memcmp(have, want, len) == 0;
}

/* ---- the small profile, and parts of it changed ---- */

#define HEADER PKG_SMALL_HEADER
#define SMALL_MF PKG_SMALL_MF
#define PUK PKG_SMALL_PUK
#define PIN_MF PKG_SMALL_PIN_MF
#define GFM PKG_SMALL_GFM
#define USIM PKG_SMALL_USIM
#define PIN_USIM PKG_SMALL_PIN_USIM
#define AKA PKG_SMALL_AKA
#define END PKG_SMALL_END
#define BEFORE_GFM HEADER SMALL_MF PUK PIN_MF
#define AFTER_GFM USIM PIN_USIM AKA END
#define BEFORE_USIM BEFORE_GFM GFM
#define AFTER_USIM PIN_USIM AKA END
#define BEFORE_AKA BEFORE_USIM USIM PIN_USIM

/* The MF with its members given here. */
#define MF_WITH(members) PKG_MF_OPEN members "} "
/* The USIM with members of its own between EF.ARR and EF.UST (members 5 to 7), and in place of EF.IMSI. */
#define USIM_5_TO_7(members) PKG_USIM_OPEN PKG_USIM_ADF PKG_USIM_IMSI PKG_USIM_ARR members PKG_USIM_UST PKG_USIM_REST "} "
#define USIM_IMSI(imsi) PKG_USIM_OPEN PKG_USIM_ADF imsi PKG_USIM_ARR PKG_USIM_UST PKG_USIM_REST "} "
#define USIM_ADF(adf) PKG_USIM_OPEN adf PKG_USIM_IMSI PKG_USIM_ARR PKG_USIM_UST PKG_USIM_REST "} "
#define GFM_WITH(operations) PKG_GFM_OPEN operations PKG_GFM_CLOSE
#define PIN_MF_WITH(codes) PKG_PIN_MF_OPEN codes "} } } "
#define PIN_USIM_WITH(codes) PKG_PIN_USIM_OPEN codes "} } } "
/* The authentication with its algoConfiguration and the members behind it. */
#define AKA_WITH(configuration, rest) "A4{ A0{ 80 00 81 01 07 } A1{ " configuration "} " rest "} "

/* ---- the small profile ---- */

static void test_small_profile(void)
{
    urdos_file_info info;
    urdos_pin_info pin;
    urdos_object object;
    urdos_object_info object_info;
    uint8_t raw[6];

    empty_card(96u, 24u, 16u);
    install(PKG_SMALL);
    ended(URDOS_PE_OK, 0);
    CHECK_EQ_U(report.count, 1);
    CHECK_EQ_U(fs.node_count, PKG_SMALL_FILES);
    CHECK_EQ_U(fs.pin_count, PKG_SMALL_PINS);
    CHECK_EQ_U(fs.object_count, PKG_SMALL_OBJECTS);

    /* The MF's template: the MF with its PINs, and every file, those the profile left out as well (clause 8.3.1). */
    CHECK(pin_refs_are("3F00", "01 0A"));
    CHECK(content_is("3F00/2FE2", 10, "98 88 02 21 43 65 87 09 21 F3", 0xFF));
    info = info_of("3F00/2F00");
    CHECK_EQ_U(info.kind, URDOS_FILE_EF_LINEAR_FIXED);
    CHECK_EQ_U(info.record_length, 32);
    CHECK_EQ_U(info.record_count, 2);
    CHECK_EQ_U(info.sfi_mode, URDOS_SFI_EXPLICIT);
    CHECK_EQ_U(info.sfi, 0x1E);
    CHECK((info.flags & URDOS_FILE_SHAREABLE) != 0u);
    CHECK(content_is("3F00/2F00", 64, "61 18 4F 10 " PKG_USIM_AID " 50 04 55 53 49 4D", 0xFF));
    CHECK(content_is("3F00/2F06", 48,
                     "80 01 01 90 00 80 01 02 A4 06 83 01 0A 95 01 08 80 01 03 A4 06 83 01 01 95 01 08 FF FF FF FF FF", 0xFF));
    /* EF.PL left out: the template's size and default, "FF...FF" (Annex A, page 71 of version 3.4.1). */
    CHECK(content_is("3F00/2F05", 2, "", 0xFF));
    info = info_of("3F00/2F05");
    CHECK_EQ_U(info.arr_fid, 0x2F06);
    CHECK_EQ_U(info.arr_record, 1);
    CHECK_EQ_U(info.lcs, URDOS_LCS_ACTIVATED);
    /* EF.UMPC left out: what the card says of itself, 10 mA and no suspension, and T_OP 'FF' with none from the profile. */
    CHECK(content_is("3F00/2F08", 5, "0A FF 02 00 00", 0x00));

    /* Generic file management: the DF is selected when it is made, the offset moves on from the pointer. */
    CHECK_EQ_U(info_of("3F00/7FF0").kind, URDOS_FILE_DF);
    CHECK(pin_refs_are("3F00/7FF0", "01 0A"));
    CHECK(content_is("3F00/7FF0/6F01", 16, "01 02 03 04 FF FF FF FF AA BB", 0xFF));
    info = info_of("3F00/7FF0/6F01");
    CHECK_EQ_U(info.arr_fid, 0x2F06);
    CHECK_EQ_U(info.arr_record, 1);
    /* "SFI is calculated from FID" when the profile gives none. */
    CHECK_EQ_U(info.sfi_mode, URDOS_SFI_FROM_FID);
    CHECK_EQ_U(urdos_fs_sfi(&info), 0x01);
    CHECK(content_is("3F00/7FF0/6F02", 16, "11 22 33 44 55 66 77 88", 0xFF));
    CHECK_EQ_U(info_of("3F00/7FF0/6F02").record_count, 2);

    /* The USIM's template. */
    info = info_of("3F00/ADF");
    CHECK_EQ_U(info.kind, URDOS_FILE_ADF);
    CHECK(pin_refs_are("3F00/ADF", "01 81 0A"));
    CHECK(content_is("ADF/6F07", 9, "08 09 10 10 00 00 00 00 10", 0xFF));
    CHECK(content_is("ADF/6F38", 14, "02", 0x00));
    CHECK(content_is("ADF/6F46", 17, "00 54 45 53 54", 0xFF));
    /* EF.Keys left out: "07FF...FF", and a high update activity (Annex A, page 77 of version 3.4.1). */
    CHECK(content_is("ADF/6F08", 33, "07", 0xFF));
    /* EF.SMS left out: "00 FF...FF" for each of its ten records of 176 octets. */
    {
        uint8_t two[2];

        CHECK(urdos_fs_read(&fs, file("ADF/6F3C"), 176u * 9u, two, 2));
        CHECK(two[0] == 0x00u && two[1] == 0xFFu);
    }
    CHECK_EQ_U(info_of("ADF/6F08").special, 0x80);
    CHECK_EQ_U(info_of("ADF/6F07").special, 0x00);
    /* An EF of an application: the EF.ARR of its own directory, by record number alone. */
    info = info_of("ADF/6F07");
    CHECK_EQ_U(info.arr_fid, 0x6F06);
    CHECK_EQ_U(info.arr_record, 2);
    CHECK_EQ_U(info.sfi, 0x07);

    /* The secrets: values as given, attempts and attributes as the module's defaults have them (clauses 8.5.1, 8.5.2). */
    pin = secret(URDOS_SECRET_PIN, 0x01, "3F00");
    CHECK_EQ_U(pin.flags, 7);
    CHECK_EQ_U(pin.tries_max, 3);
    CHECK_EQ_U(pin.tries_left, 3);
    CHECK_EQ_U(pin.unblock_ref, 1);
    CHECK(memcmp(pin.value, "1234\xFF\xFF\xFF\xFF", 8) == 0);
    pin = secret(URDOS_SECRET_PIN, 0x0A, "3F00");
    CHECK_EQ_U(pin.unblock_ref, 0);
    pin = secret(URDOS_SECRET_PIN, 0x81, "3F00/ADF");
    CHECK_EQ_U(pin.unblock_ref, 1);
    pin = secret(URDOS_SECRET_PUK, 0x01, "3F00");
    CHECK_EQ_U(pin.tries_max, 10);
    CHECK_EQ_U(pin.tries_left, 10);
    CHECK(memcmp(pin.value, "12345678", 8) == 0);

    /* Milenage for the USIM, its numbers, and the profile's limit on authentications at the MF. */
    object = urdos_fs_object_find(&fs, URDOS_OBJECT_AKA, file("3F00/ADF"));
    CHECK(object != URDOS_OBJECT_NONE && urdos_fs_object_info(&fs, object, &object_info));
    CHECK_EQ_U(object_info.variant, URDOS_AKA_MILENAGE);
    CHECK(urdos_fs_object_find(&fs, URDOS_OBJECT_SQN, file("3F00/ADF")) != URDOS_OBJECT_NONE);
    object = urdos_fs_object_find(&fs, URDOS_OBJECT_AUTH_COUNT, file("3F00"));
    CHECK(object != URDOS_OBJECT_NONE && urdos_fs_object_read(&fs, object, raw, sizeof(raw)));
    CHECK(memcmp(raw, "\x01\x00\x00\x00\x00\x00", 6) == 0);
}

/*
 * EF.UMPC: "the eUICC may ignore any modification provided by the Profile or by the MF template,
 * including attributes (e.g. Access rules, size), except for the content of the second byte"
 * (Annex A, MF template). Bytes 1 and 3 are the card's (TS 102 221 v18.4 clause 13.6), 4 and 5
 * RFU, the second the profile's.
 */
static void test_umpc(void)
{
    uint8_t umpc[URDOS_UMPC_SIZE];

    urdos_features_umpc(&urdos_build_features, 0x3Cu, umpc);
    CHECK(memcmp(umpc, "\x0A\x3C\x02\x00\x00", URDOS_UMPC_SIZE) == 0);
    empty_card(96u, 24u, 16u);
    install(HEADER MF_WITH(PKG_MF_MF PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR "A7{ 83 05 3C 3C 03 FF FF }") PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(content_is("3F00/2F08", 5, "0A 3C 02 00 00", 0x00));
    /* A size too small for what the card says is not taken; a larger one is, with all its content. */
    install(HEADER MF_WITH(PKG_MF_MF PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR "A7{ A1{ 80 01 03 } 83 02 FF 20 }") PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(content_is("3F00/2F08", 5, "0A 20 02 00 00", 0x00));
    install(HEADER MF_WITH(PKG_MF_MF PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR "A7{ A1{ 80 01 08 } 83 08 3C 3C 00 00 00 11 22 33 }") PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(content_is("3F00/2F08", 8, "0A 3C 02 00 00 11 22 33", 0x00));
    install(HEADER MF_WITH(PKG_MF_MF PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR "A7{ A1{ C7 02 2F E2 } }") PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK((info_of("3F00/2F08").flags & URDOS_FILE_LINK) == 0u);
    CHECK(content_is("3F00/2F08", 5, "0A FF 02 00 00", 0x00));
    CHECK(content_is("3F00/2FE2", 10, "98 88 02 21 43 65 87 09 21 F3", 0xFF));
}

/* ---- the service tables (tools/data/uicc_services.tsv) ---- */

/*
 * The services that wait for a card function, by function: the table written out a second time,
 * from TS 31.102 v19.5 clause 4.2.8 (EF UST) and TS 31.103 v19 clause 4.2.7 (EF IST). A service
 * list ends at its first 0.
 */
static const struct {
    uint16_t function;
    uint8_t ust[24];
    uint8_t ist[12];
} WAITING[] = {
    /* 6, BDN, with 30: "BDN shall only be available if Call Control is available" (TS 31.102 v19.5 clause 4.2.44, page 64). */
    { URDOS_FUNCTION_TOOLKIT, { 6, 30, 31, 32, 54, 70, 72, 77, 87, 93, 94, 95, 99, 103, 104, 105, 113, 128 }, { 9, 10, 11, 12, 13, 14, 16 } },
    { URDOS_FUNCTION_USAT_PAIRING, { 102 }, { 0 } },
    { URDOS_FUNCTION_BER_TLV, { 67, 109, 115, 119, 120, 132, 134 }, { 15, 18, 19, 21 } },
    { URDOS_FUNCTION_AKA_GBA, { 68 }, { 2 } },
    { URDOS_FUNCTION_AKA_LKE, { 76 }, { 4 } },
    { URDOS_FUNCTION_AKA_MBMS, { 69 }, { 0 } },
    { URDOS_FUNCTION_AKA_VGCS, { 64, 65 }, { 0 } },
    { URDOS_FUNCTION_AKA_HTTP, { 0 }, { 3 } },
    { URDOS_FUNCTION_BCAST, { 75 }, { 0 } },
    { URDOS_FUNCTION_NAI, { 130 }, { 0 } },
    { URDOS_FUNCTION_SUCI_NSWO, { 142 }, { 0 } },
    { URDOS_FUNCTION_NETWORK_ID, { 146 }, { 0 } },
    /* IST 8, SM-over-IP "including data download via SMS-PP" (TS 31.103 v19 clause 4.2.7, page 17): as UST 28. */
    { URDOS_FUNCTION_SMS_PP_DOWNLOAD, { 28 }, { 8 } },
    /* Data download via SMS-CB, ENVELOPE (CELL BROADCAST DOWNLOAD) to the OTA (TS 31.111 v19.4 clause 7.1.2.2). */
    { URDOS_FUNCTION_SMS_CB_DOWNLOAD, { 29 }, { 0 } },
    /* EF NCP-IP, read by the BIP agent for a PUSH (TS 31.116 v19 clause 7.2). */
    { URDOS_FUNCTION_NCP_IP, { 80 }, { 0 } },
};

/* Every octet of an EF set to one value, as a terminal could have left it. */
static void fill(const char *path, uint8_t value)
{
    uint8_t octets[64];
    urdos_file_info info = info_of(path);

    CHECK(info.size <= sizeof(octets));
    memset(octets, value, sizeof(octets));
    CHECK(urdos_fs_write(&fs, file(path), 0u, octets, info.size));
}

/* A table of all ones but for the services listed, as far as its size reaches. */
static bool cleared_are(const char *path, const uint8_t *services)
{
    uint8_t want[64];
    uint8_t have[64];
    urdos_file_info info = info_of(path);

    if (info.size > sizeof(want) || !urdos_fs_read(&fs, file(path), 0u, have, info.size)) {
        return false;
    }
    memset(want, 0xFF, sizeof(want));
    for (size_t i = 0; services[i] != 0u; i++) {
        if ((services[i] - 1u) / 8u < info.size) {
            want[(services[i] - 1u) / 8u] &= (uint8_t)~(1u << ((services[i] - 1u) % 8u));
        }
    }
    return memcmp(have, want, info.size) == 0;
}

/* With every function but each one in turn, a table of all ones loses that function's services, and only those. */
static void each_function(const char *path, bool isim)
{
    static const uint8_t none[] = { 0 };
    urdos_features features = urdos_build_features;

    for (size_t i = 0; i < sizeof(WAITING) / sizeof(WAITING[0]); i++) {
        fill(path, 0xFF);
        features.functions = (uint16_t)((unsigned)URDOS_FUNCTIONS_ALL & ~(unsigned)WAITING[i].function);
        CHECK(urdos_services_settle(&fs, &features));
        CHECK(cleared_are(path, isim ? WAITING[i].ist : WAITING[i].ust));
    }
    fill(path, 0xFF);
    features.functions = URDOS_FUNCTIONS_ALL;
    CHECK(urdos_services_settle(&fs, &features));
    CHECK(cleared_are(path, none));
}

#define USIM_UST(ust) PKG_USIM_OPEN PKG_USIM_ADF PKG_USIM_IMSI PKG_USIM_ARR ust PKG_USIM_REST "} "
/* The same USIM element without "mandated" in its header (identification 5): a feature-not-supported is a warning. */
#define USIM_UST_OPTIONAL(ust) "B3{ A0{ 81 01 05 } 81 06 67 81 0F 01 02 04 " PKG_USIM_ADF PKG_USIM_IMSI PKG_USIM_ARR ust PKG_USIM_REST "} "
#define FF19 "FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF"
#define USIM_GFM_AID "A0 00 00 00 87 10 02 FF FF FF FF 89 00 00 03 00"
#define ISIM_GFM_AID "A0 00 00 00 87 10 04 FF FF FF FF 89 00 00 01 00"
#define CSIM_GFM_AID "A0 00 00 03 43 10 02 FF FF FF FF 89 00 00 01 00"
/* An application made by generic file management, '7FF2', with one transparent EF of `size` octets in it. */
#define GFM_APP(aid, fid, size, content) "62{ 82 02 78 21 83 02 7F F2 84 10 " aid " 8B 03 2F 06 01 C6 02 01 0A } " \
                                         "62{ 82 02 41 21 83 02 " fid " 8B 03 2F 06 01 80 01 " size " } 81 " size " " content " "

/*
 * A USIM made by generic file management is the application the AKA parameters after its files belong to (TCA v3.4.1
 * clause 8.4.1: they come "subsequent to the PEs describing its file system (i.e., PEs containing USIM, ISIM, SSIM or
 * CSIM files, PE-GenericFileManagement and PE-PINCodes)"). Found by TCA v3.4 test case 8.2.3.1: before, the
 * card answered invalid-request-format, the application unknown to it.
 */
static void test_application_by_gfm(void)
{
    empty_card(96u, 24u, 16u);
    install(BEFORE_GFM GFM_WITH(GFM_APP(USIM_GFM_AID, "6F 07", "09", "08 09 10 10 00 00 00 00 10")) PIN_USIM AKA END);
    ended(URDOS_PE_OK, 0);
    CHECK(urdos_fs_object_find(&fs, URDOS_OBJECT_AKA, file("3F00/ADF")) != URDOS_OBJECT_NONE);
    /* An application of no NAA's name made there: still the application, and the parameters are its own. */
    install(BEFORE_GFM GFM_WITH(GFM_APP(CSIM_GFM_AID, "6F 07", "03", "FF FF FF")) PIN_USIM AKA END);
    ended(URDOS_PE_OK, 0);
    CHECK(urdos_fs_object_find(&fs, URDOS_OBJECT_AKA, file("3F00/ADF")) != URDOS_OBJECT_NONE);
    /*
     * A USIM made there is a USIM to the templates of its application after it: PE-OPT-USIM (template 2.23.143.1.2.5.1,
     * no file of its own) is taken; where the application is of no NAA it has none to go in.
     */
    install(BEFORE_GFM GFM_WITH(GFM_APP(USIM_GFM_AID, "6F 07", "09", "08 09 10 10 00 00 00 00 10")) PIN_USIM
            "B4{ A0{ 81 01 0D } 81 07 67 81 0F 01 02 05 01 } " AKA END);
    ended(URDOS_PE_OK, 0);
    install(BEFORE_GFM GFM_WITH(GFM_APP(CSIM_GFM_AID, "6F 07", "03", "FF FF FF")) PIN_USIM
            "B4{ A0{ 81 01 0D } 81 07 67 81 0F 01 02 05 01 } " AKA END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 0);
}

/*
 * The files of GBA and MBMS in the optional USIM and ISIM templates, on a build without either (this one has both):
 * "the creation of these files shall be skipped by the eUICC if these functionalities are not supported", answered
 * feature-not-supported with additional-information '3' for the USIM's (both lacking), '1' for the ISIM's; the rest
 * of the element made as without them, the content given to a skipped file nowhere; "If "mandated" is set in the PE
 * header, the installation of the Profile shall be aborted" (TCA v3.4.1 clauses 9.5.2 and 9.6.2; TCA v3.4 test
 * cases 8.2.11.7 and 8.2.11.10). By the template's identifiers of the files, whatever FID the profile gives.
 */
#define OPT_USIM_1(header, members) "B4{ A0{ " header "} 81 07 67 81 0F 01 02 05 01 " members "} "
#define OPT_ISIM_1(header, members) "B6{ A0{ " header "} 81 07 67 81 0F 01 02 09 01 " members "} "
/* EF MSK (member 56) with the record length and size its template leaves to the profile (two records of 20). */
#define LI_EHPLMN_GBA_MSK "A2{ } BF 37{ A1{ 80 01 05 } 83 05 11 22 33 44 55 } BF 38{ A1{ 82 04 42 21 00 14 80 01 28 } } " \
                          "BF 3A{ 83 03 00 F1 10 } "
#define LI_EHPLMN "A2{ } BF 3A{ 83 03 00 F1 10 } "

static void test_os_files_skipped(void)
{
    uint8_t li[6], li_without[6];
    const urdos_pe_status *warning;

    empty_card(96u, 24u, 16u);
    install(BEFORE_USIM USIM PIN_USIM OPT_USIM_1("81 01 0D ", LI_EHPLMN) AKA END);
    ended(URDOS_PE_OK, 0);
    CHECK(urdos_fs_read(&fs, file("ADF/6F05"), 0, li_without, sizeof(li_without)));
    CHECK(report.count == 1u);

    install(BEFORE_USIM USIM PIN_USIM OPT_USIM_1("81 01 0D ", LI_EHPLMN_GBA_MSK) AKA END);
    ended(URDOS_PE_OK, 0);
    /*
     * GBA is built: MBMS as well. EF GBABP and EF MSK are made and the element answers nothing; the
     * skip answers '2' or '3' only on a build without them (core/src/pkg_files.c os_services_lacking).
     */
    CHECK(report.count == 1u);
    warning = &report.status[0];
    CHECK(warning->status != URDOS_PE_FEATURE_NOT_SUPPORTED);
    CHECK(file("ADF/6FD6") != URDOS_NODE_NONE && file("ADF/6FD7") != URDOS_NODE_NONE);
    CHECK(urdos_fs_read(&fs, file("ADF/6F05"), 0, li, sizeof(li)) && memcmp(li, li_without, sizeof(li)) == 0);
    CHECK(content_is("ADF/6FD9", 15, "00 F1 10", 0xFF));
    /* No PEStatus { status 10, identification 13, ... } in the answer. */
    {
        static const uint8_t member[] = { 0x80u, 0x01u, 0x0Au, 0x81u, 0x01u, 0x0Du };
        bool seen = false;

        for (size_t i = 0; i + sizeof(member) <= response_len; i++) {
            seen = seen || memcmp(&response[i], member, sizeof(member)) == 0;
        }
        CHECK(!seen);
    }

    /* Mandated: made as well. */
    install(BEFORE_USIM USIM PIN_USIM OPT_USIM_1("80 00 81 01 0D ", LI_EHPLMN_GBA_MSK) AKA END);
    ended(URDOS_PE_OK, 0);
    CHECK(!report.aborted && file("ADF/6FD7") != URDOS_NODE_NONE);
    /* Mandated and without those files: made. */
    install(BEFORE_USIM USIM PIN_USIM OPT_USIM_1("80 00 81 01 0D ", LI_EHPLMN) AKA END);
    ended(URDOS_PE_OK, 0);

    /* The ISIM's EF GBABP, given another FID by the profile: made, GBA being built. */
    install(BEFORE_GFM GFM_WITH(GFM_APP(ISIM_GFM_AID, "6F 07", "03", "F3 40 FF")) OPT_ISIM_1("81 01 0E ", "A7{ A1{ 83 02 6F E0 80 01 05 } } ")
            USIM_UST("A8{ A1{ 80 01 04 } 83 04 DF FF FF 0F }") PIN_USIM AKA END);
    ended(URDOS_PE_OK, 0);
    CHECK(report.count == 1u);
    CHECK(file("ADF/6FE0") != URDOS_NODE_NONE && file("ADF/6FD5") == URDOS_NODE_NONE);
    /* Both in one package: each element answers its own. */
    install(BEFORE_GFM GFM_WITH(GFM_APP(ISIM_GFM_AID, "6F 07", "03", "F3 40 FF")) OPT_ISIM_1("81 01 0E ", "A7{ A1{ 80 01 05 } } ")
            USIM_UST("A8{ A1{ 80 01 04 } 83 04 DF FF FF 0F }") PIN_USIM OPT_USIM_1("81 01 0F ", LI_EHPLMN_GBA_MSK) AKA END);
    ended(URDOS_PE_OK, 0);
    CHECK(report.count == 1u);

    /* The largest answer: the statuses the report keeps, each member at its largest value, the installation aborted. */
    {
        static urdos_install full;
        static uint8_t out[URDOS_INSTALL_RESPONSE_MAX];

        memset(&full, 0, sizeof(full));
        full.report.count = URDOS_INSTALL_WARNINGS + 1u;
        full.report.aborted = true;
        for (unsigned i = 0; i < full.report.count; i++) {
            urdos_pe_status *entry = &full.report.status[i];

            entry->status = 40959u; /* the top of the range [36864...40959] the format's test specification names */
            entry->identified = true;
            entry->identification = 32767u; /* UInt15 */
            entry->with_additional = true;
            entry->additional = 255u; /* UInt8 */
            entry->with_offset = true;
            entry->offset = 0x7FFFFFFFu; /* UInt31 */
        }
        /* With the statusMessage of warnings only counted, which is the one part of the bound left out here. */
        full.report.warnings_dropped = 65535u;
        CHECK_EQ_U(urdos_install_response(&full, out, sizeof(out)), URDOS_INSTALL_RESPONSE_MAX - (URDOS_INSTALL_MESSAGE_MAX - 33u));
        CHECK_EQ_U(urdos_install_response(&full, out, URDOS_INSTALL_RESPONSE_MAX - (URDOS_INSTALL_MESSAGE_MAX - 33u) - 1u), 0u);
        /* And without it, the bound less the message's two octets and 64. */
        full.report.warnings_dropped = 0u;
        CHECK_EQ_U(urdos_install_response(&full, out, sizeof(out)), URDOS_INSTALL_RESPONSE_MAX - 2u - URDOS_INSTALL_MESSAGE_MAX);
    }
}

static void test_service_tables(void)
{
    empty_card(96u, 24u, 16u);
    /*
     * This build has of the functions BER-TLV files (67, 109, 115,
     * 119, 120, 132, 134), the NAI (130) and SMS-PP download (28):
     * the USIM's whole table loses every other service that waits.
     */
    /*
     * Each table that loses a service the profile set is a feature-not-supported of the element that made or last
     * wrote it (TCA v3.4.1 clause 8.3.5, page 45), a warning: the installation goes on with the bit cleared, the
     * USIM element mandated or not (only a feature the header's eUICC-Mandatory-services names aborts, see below).
     */
    /*
     * The warnings follow URDOS_INSTALL_SERVICE_WARNINGS (urdos/features.h; core/src/pkg_install.c services_settle):
     * without it the bits are cleared without a word, as the recorded download's card did.
     */
    install(BEFORE_USIM USIM_UST("A8{ A1{ 80 01 13 } 83 13 " FF19 " }") AFTER_USIM);
    ended(URDOS_PE_OK, 0);
    if (URDOS_INSTALL_SERVICE_WARNINGS) {
        CHECK(!report.aborted && report.count == 2u && warned(URDOS_PE_FEATURE_NOT_SUPPORTED, 5u) && report.status[0].with_offset &&
              !report.status[0].with_additional);
        /* The place is the USIM element's ef-ust, past its header and three members: not PE-End's. */
        CHECK(report.status[0].offset > 20u && report.status[0].offset < package_len);
        {
            uint32_t at_ust = report.status[0].offset;

            /* Not mandated: the same warning at the same place. */
            install(BEFORE_USIM USIM_UST_OPTIONAL("A8{ A1{ 80 01 13 } 83 13 " FF19 " }") AFTER_USIM);
            ended(URDOS_PE_OK, 0);
            CHECK(report.count == 2u && warned(URDOS_PE_FEATURE_NOT_SUPPORTED, 5u) && report.status[0].with_offset && !report.status[0].with_additional);
            /* The header without "80 00" is two octets shorter. */
            CHECK_EQ_U(report.status[0].offset + 2u, at_ust);
        }
    } else {
        CHECK(!report.aborted && report.count == 1u);
        install(BEFORE_USIM USIM_UST_OPTIONAL("A8{ A1{ 80 01 13 } 83 13 " FF19 " }") AFTER_USIM);
        ended(URDOS_PE_OK, 0);
        CHECK_EQ_U(report.count, 1u);
    }
    /* BDN (6) goes with Call Control (30): TS 31.102 v19.5 clause 4.2.44, page 64. */
    /* GBA (68), 5G NSWO (142) and the NID (146) stay: Local Key
     * Establishment (76): Data download via SMS-CB (29) and NCP-IP (80). */
    /* MBMS (69, byte 9 b5) stays. */
    CHECK(content_is("ADF/6F38", 19, "DF FF FF 1F FF FF DF 7F 5E EB BF 8F 1B FE FE 7F FF FF FF", 0xFF));
    each_function("ADF/6F38", false);
    /* A table shorter than the list is not grown: the services past its end are not in it. */
    install(BEFORE_USIM USIM_UST_OPTIONAL("A8{ A1{ 80 01 04 } 83 04 FF FF FF FF }") AFTER_USIM);
    ended(URDOS_PE_OK, 0);
    CHECK(URDOS_INSTALL_SERVICE_WARNINGS ? warned(URDOS_PE_FEATURE_NOT_SUPPORTED, 5u) : report.count == 1u);
    CHECK(content_is("ADF/6F38", 4, "DF FF FF 1F", 0xFF));
    /* A table that asks for nothing the build lacks: ok alone, mandated or not. */
    install(BEFORE_USIM USIM_UST("A8{ A1{ 80 01 04 } 83 04 DF FF FF 0F }") AFTER_USIM);
    ended(URDOS_PE_OK, 0);
    CHECK(report.count == 1u);
    /*
     * An ISIM, made here by generic file management: '6F07' is its EF IST. In the USIM it is EF
     * IMSI, untouched. The USIM, the second application, is settled as well.
     */
    install(BEFORE_GFM GFM_WITH(GFM_APP(ISIM_GFM_AID, "6F 07", "03", "FF FF FF")) USIM_UST_OPTIONAL("A8{ A1{ 80 01 04 } 83 04 FF FF FF FF }") PIN_USIM AKA END);
    ended(URDOS_PE_OK, 0);
    /* Two warnings: generic file management (4) for the IST it wrote, the USIM element (5) for its UST. */
    CHECK(URDOS_INSTALL_SERVICE_WARNINGS ? (report.count == 3u && warned(URDOS_PE_FEATURE_NOT_SUPPORTED, 4u) && warned(URDOS_PE_FEATURE_NOT_SUPPORTED, 5u))
                             : report.count == 1u);
    /* IST 15, 18, 19 and 21 wait for BER-TLV files, which are built; 23 and 24 are past the list. */
    CHECK(content_is("ADF/6F07", 3, "FB 40 FF", 0xFF)); /* and GBA (2), LKE (4) and SM-over-IP (8) */
    CHECK(content_is("ADF2/6F07", 9, "08 09 10 10 00 00 00 00 10", 0xFF));
    CHECK(content_is("ADF2/6F38", 4, "DF FF FF 1F", 0xFF));
    each_function("ADF/6F07", true);
    /* A USIM that generic file management made, beside the profile's own: known by its name too. */
    install(BEFORE_GFM GFM_WITH(GFM_APP(USIM_GFM_AID, "6F 38", "04", "FF FF FF FF")) AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(content_is("ADF/6F38", 4, "DF FF FF 1F", 0xFF));
    CHECK(URDOS_INSTALL_SERVICE_WARNINGS ? (report.count == 2u && warned(URDOS_PE_FEATURE_NOT_SUPPORTED, 4u)) : report.count == 1u);
    /* In a CSIM '6F38' is another file: not touched. */
    install(BEFORE_GFM GFM_WITH(GFM_APP(CSIM_GFM_AID, "6F 38", "04", "FF FF FF FF")) AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(content_is("ADF/6F38", 4, "FF FF FF FF", 0xFF));
    /* A USIM's '6F38' that is not a transparent EF is no service table: left as it is. */
    install(BEFORE_GFM GFM_WITH("62{ 82 02 78 21 83 02 7F F2 84 10 " USIM_GFM_AID " 8B 03 2F 06 01 C6 02 01 0A } "
                                "62{ 82 04 42 21 00 04 83 02 6F 38 8B 03 2F 06 01 80 01 08 } 81 04 FF FF FF FF ") AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(content_is("ADF/6F38", 8, "FF FF FF FF", 0xFF));
    /*
     * More tables than the writers' list holds. Generic file management, one element each
     * (identification '23' to '29'), makes six ISIMs whose EF IST asks for nothing and a USIM with EF
     * UST and, in DF ProSe, EF PST asking for nothing: eight tables fill the list. The profile's own
     * USIM (eight applications, URDOS_INSTALL_APPLICATIONS) writes a ninth whose services are cleared
     * with no writer kept: a warning without identification and place, the installation going on.
     */
#define ISIM_N(n) "A1{ A0{ 81 01 2" n " } A1{ 30{ 62{ 82 02 78 21 83 02 7F F" n " 84 10 A0 00 00 00 87 10 04 FF FF FF FF 89 00 00 0" n \
                  " 00 8B 03 2F 06 01 C6 02 01 0A } 62{ 82 02 41 21 83 02 6F 07 8B 03 2F 06 01 80 01 03 } 81 03 00 00 00 } } } "
    install(BEFORE_GFM ISIM_N("3") ISIM_N("4") ISIM_N("5") ISIM_N("6") ISIM_N("7") ISIM_N("8")
            "A1{ A0{ 81 01 29 } A1{ 30{ " GFM_APP(USIM_GFM_AID, "6F 38", "04", "00 00 00 00")
            "62{ 82 02 78 21 83 02 5F 90 8B 03 2F 06 01 C6 02 01 0A } 62{ 82 02 41 21 83 02 4F 10 8B 03 2F 06 01 80 01 02 } 81 02 00 00 } } } "
            USIM_UST_OPTIONAL("A8{ A1{ 80 01 13 } 83 13 " FF19 " }") PIN_USIM AKA END);
#undef ISIM_N
    ended(URDOS_PE_OK, 0);
    CHECK_EQ_U(report.count, URDOS_INSTALL_SERVICE_WARNINGS ? 2u : 1u);
    CHECK_EQ_U(report.status[report.count - 1u].identification, 0u); /* an ok names no element */
    CHECK(!URDOS_INSTALL_SERVICE_WARNINGS ||
          (installed && !report.aborted && report.count == 2u && report.status[0].status == URDOS_PE_FEATURE_NOT_SUPPORTED &&
           !report.status[0].identified && !report.status[0].with_offset && !report.status[0].with_additional));
    /* A feature the header's eUICC-Mandatory-services names and the
     * build lacks (cave, '86'): aborted at the header, no file made. */
    install("A0{ 80 01 02 81 01 03 83 0A 98 88 02 21 43 65 87 09 21 F3 A5{ 81 00 84 00 86 00 }"
            " A6{ 06 06 67 81 0F 01 02 01 06 06 67 81 0F 01 02 04 } } " SMALL_MF PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_FEATURE_NOT_SUPPORTED, 0);
    /* The place is in the header's list ('86' is its 27th octet), not in a file of a later element. */
    CHECK(report.aborted && report.count == 1u && report.status[0].with_offset && report.status[0].offset < 40u);
    /* The warnings above came under the header's own list (usim, milenage: PKG_SMALL_HEADER), which the build has. */
}

/* ---- a template's File (clause 8.3.2, Figure 2; clause 8.3.3) ---- */

static void test_figure_2(void)
{
    empty_card(96u, 24u, 16u);
    /* doNotCreate: the file is not made, in an application. */
    install(BEFORE_USIM USIM_5_TO_7("A5{ 80 00 }") AFTER_USIM);
    ended(URDOS_PE_OK, 0);
    CHECK_EQ_U(fs.node_count, PKG_SMALL_FILES - 1u);
    CHECK(file("ADF/6F08") == URDOS_NODE_NONE);
    CHECK(file("ADF/6F09") != URDOS_NODE_NONE);
    /* doNotCreate "has no effect for the creation of files in the MF". */
    install(HEADER MF_WITH(PKG_MF_MF "A3{ 80 00 }" PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(file("3F00/2F05") != URDOS_NODE_NONE);
    /* Nothing follows doNotCreate, and it has no value. */
    install(BEFORE_USIM USIM_5_TO_7("A5{ 80 00 83 01 00 }") AFTER_USIM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 5);
    install(BEFORE_USIM USIM_5_TO_7("A5{ 80 01 00 }") AFTER_USIM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 5);
    /* Not an Fcp either: it would make the file doNotCreate left out. */
    install(BEFORE_USIM USIM_5_TO_7("A5{ 80 00 A1{ 8A 01 05 } }") AFTER_USIM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 5);
    /* An empty File for a file whose records and size the profile has to give: "the file creation will fail". */
    install(HEADER MF_WITH(PKG_MF_MF PKG_MF_ICCID PKG_MF_DIR "A6{ }") PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 1);
    /* "FID given?": the profile's identifier. */
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ 83 02 6F 10 } 83 09 08 09 10 10 00 00 00 00 10 }") AFTER_USIM);
    ended(URDOS_PE_OK, 0);
    CHECK(file("ADF/6F07") == URDOS_NODE_NONE);
    CHECK(content_is("ADF/6F10", 9, "08 09 10 10 00 00 00 00 10", 0xFF));
    /* Content before any Fcp makes the file as the template has it; an offset moves the pointer on. */
    install(HEADER MF_WITH(PKG_MF_MF "A4{ 82 01 02 83 02 AA BB }" PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(content_is("3F00/2FE2", 10, "FF FF AA BB", 0xFF));
    /* "writing a value beyond the file size will generate an error Invalid-parameter", by content and by offset. */
    install(HEADER MF_WITH(PKG_MF_MF "A4{ 83 0B 98 88 02 21 43 65 87 09 21 F3 00 }" PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 1);
    install(HEADER MF_WITH(PKG_MF_MF "A4{ 82 01 0B }" PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 1);
    install(HEADER MF_WITH(PKG_MF_MF "A4{ 82 01 09 83 02 AA BB }" PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 1);
    install(HEADER MF_WITH(PKG_MF_MF "A4{ 82 01 06 82 01 06 }" PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 1);
    /* An alternative a File does not have. */
    install(HEADER MF_WITH(PKG_MF_MF "A4{ 84 01 00 }" PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 1);
}

static void test_template_changes(void)
{
    empty_card(96u, 24u, 16u);
    /* "Changing the file type (byte 1 of fileDescriptor) as defined in the template is not allowed." */
    install(HEADER MF_WITH(PKG_MF_MF PKG_MF_ICCID PKG_MF_DIR "A6{ A1{ 82 02 41 21 80 01 30 } }") PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 1);
    install(HEADER MF_WITH(PKG_MF_MF PKG_MF_ICCID PKG_MF_DIR "A6{ A1{ 82 03 42 21 00 80 01 30 } }") PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 1);
    /* A transparent file's descriptor has two octets (TS 102 221 v18.4 clause 11.1.1.4.3). */
    install(HEADER MF_WITH(PKG_MF_MF "A4{ A1{ 82 04 41 21 00 10 } }" PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 1);
    /* Another type in a descriptor of the right length: a cyclic EF for the linear fixed EF.ARR, a linear fixed one for EF.ICCID. */
    install(HEADER MF_WITH(PKG_MF_MF PKG_MF_ICCID PKG_MF_DIR "A6{ A1{ 82 04 46 21 00 10 80 01 30 } }") PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 1);
    install(HEADER MF_WITH(PKG_MF_MF "A4{ A1{ 82 02 42 21 } }" PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 1);
    /* What the type byte may change: shareable or not. */
    install(HEADER MF_WITH(PKG_MF_MF PKG_MF_ICCID "A5{ A1{ 82 04 02 21 00 20 80 01 40 } }" PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK((info_of("3F00/2F00").flags & URDOS_FILE_SHAREABLE) == 0u);
    /* The life cycle status, and security attributes as a record alone or with their EF.ARR. */
    install(HEADER MF_WITH(PKG_MF_MF "A4{ A1{ 8A 01 04 8B 01 03 } }" PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK_EQ_U(info_of("3F00/2FE2").lcs, 0x04);
    CHECK_EQ_U(info_of("3F00/2FE2").arr_fid, 0x2F06);
    CHECK_EQ_U(info_of("3F00/2FE2").arr_record, 3);
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ 8B 03 2F 06 02 } }") AFTER_USIM);
    ended(URDOS_PE_OK, 0);
    CHECK_EQ_U(info_of("ADF/6F07").arr_fid, 0x2F06);
    CHECK_EQ_U(info_of("ADF/6F07").arr_record, 2);
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ 8B 02 2F 06 } }") AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 5);
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ 8B 01 00 } }") AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 5);
    /* A file size, on the fewest octets. */
    install(BEFORE_USIM PKG_USIM_OPEN PKG_USIM_ADF PKG_USIM_IMSI PKG_USIM_ARR PKG_USIM_UST "AD{ A1{ 80 01 20 } }"
                                                                                             "AE{ 83 01 00 } B2{ 83 02 00 01 } B6{ 83 04 11 F2 FF 00 } } " AFTER_USIM);
    ended(URDOS_PE_OK, 0);
    CHECK(content_is("ADF/6F46", 32, "", 0xFF));
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ 80 02 00 09 } }") AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 5);
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ 80 00 } }") AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 5);
    /* shortEFID: none, one in bits 8 to 4, and nothing else. */
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ 88 00 } }") AFTER_USIM);
    ended(URDOS_PE_OK, 0);
    CHECK_EQ_U(info_of("ADF/6F07").sfi_mode, URDOS_SFI_NONE);
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ 88 01 10 } }") AFTER_USIM);
    ended(URDOS_PE_OK, 0);
    CHECK_EQ_U(info_of("ADF/6F07").sfi_mode, URDOS_SFI_EXPLICIT);
    CHECK_EQ_U(info_of("ADF/6F07").sfi, 0x02);
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ 88 01 11 } }") AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 5);
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ 88 02 10 00 } }") AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 5);
    /* proprietaryEFInfo: special file information and one pattern (TS 102 222 v17.1 clause 6.3.2.2.2). */
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ A5{ C0 01 80 C1 02 00 33 } } }") AFTER_USIM);
    ended(URDOS_PE_OK, 0);
    CHECK(content_is("ADF/6F07", 9, "00 33", 0x33));
    CHECK_EQ_U(info_of("ADF/6F07").special, 0x80);
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ A5{ C2 02 01 02 } } }") AFTER_USIM);
    ended(URDOS_PE_OK, 0);
    CHECK(content_is("ADF/6F07", 9, "01 02 01 02 01 02 01 02 01", 0xFF));
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ A5{ C1 01 00 C2 01 01 } } }") AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 5);
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ A5{ C1 01 00 C0 01 80 } } }") AFTER_USIM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 5);
    /* maximumFileSize and fileDetails are for a BER-TLV file. */
    install(BEFORE_USIM USIM_IMSI("A3{ A1{ A5{ 86 01 20 } } }") AFTER_USIM);
    ended(URDOS_PE_INVALID_PARAMETER, 5);
    /* The table of clause 8.3.3: what an EF and what a directory may not be given. */
    install(HEADER MF_WITH(PKG_MF_MF "A4{ A1{ C6 01 01 } }" PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 1);
    install(HEADER MF_WITH(PKG_MF_MF "A4{ A1{ 84 05 A0 00 00 00 01 } }" PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 1);
    install(HEADER MF_WITH("A2{ A1{ 82 02 78 21 C6 02 01 0A } }" PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 1);
    install(HEADER MF_WITH("A2{ A1{ 84 05 A0 00 00 00 01 C6 02 01 0A } }" PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 1);
    install(HEADER MF_WITH("A2{ A1{ 80 01 10 C6 02 01 0A } }" PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 1);
    /* A directory's PIN status template is the profile's to give, an application's name and identifier too ("M"). */
    install(HEADER MF_WITH("A2{ }" PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 1);
    install(HEADER MF_WITH("A2{ A1{ 8A 01 05 } }" PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 1);
    install(BEFORE_USIM USIM_ADF("A2{ A1{ 83 02 7F F1 C6 03 01 81 0A } }") AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 5);
    install(BEFORE_USIM USIM_ADF("A2{ A1{ 84 10 " PKG_USIM_AID " C6 03 01 81 0A } }") AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 5);
    /* The MF is '3F00'. */
    install(HEADER MF_WITH("A2{ A1{ 83 02 3F 01 C6 02 01 0A } }" PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 1);
}

static void test_template_members(void)
{
    empty_card(96u, 24u, 16u);
    /* A member this version of the template does not have, members out of order, a mandatory one left out. */
    install(BEFORE_USIM PKG_USIM_OPEN PKG_USIM_ADF PKG_USIM_IMSI PKG_USIM_ARR PKG_USIM_UST PKG_USIM_REST "BA{ } } " AFTER_USIM);
    ended(URDOS_PE_INVALID_PARAMETER, 5);
    install(BEFORE_USIM PKG_USIM_OPEN PKG_USIM_ADF PKG_USIM_ARR PKG_USIM_IMSI PKG_USIM_UST PKG_USIM_REST "} " AFTER_USIM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 5);
    /* Two optional members swapped: out of order, not a member the template lacks. */
    install(BEFORE_USIM USIM_5_TO_7("A6{ } A5{ }") AFTER_USIM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 5);
    install(BEFORE_USIM PKG_USIM_OPEN PKG_USIM_ADF PKG_USIM_ARR PKG_USIM_UST PKG_USIM_REST "} " AFTER_USIM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 5);
    /* A primitive member where a File stands. */
    install(BEFORE_USIM PKG_USIM_OPEN PKG_USIM_ADF "83 01 00 " PKG_USIM_ARR PKG_USIM_UST PKG_USIM_REST "} " AFTER_USIM);
    ended(URDOS_PE_INVALID_PARAMETER, 5);
    /* The template of another element, and an element without its template. */
    install(BEFORE_USIM "B3{ A0{ 80 00 81 01 05 } 81 06 67 81 0F 01 02 01 " PKG_USIM_ADF "} " AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 5);
    install(BEFORE_USIM "B3{ A0{ 80 00 81 01 05 } " PKG_USIM_ADF "} " AFTER_USIM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 5);
    install(BEFORE_USIM "B3{ A0{ 80 00 81 01 05 } } " AFTER_USIM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 5);
    /* A template that is not in the module's list, for a mandated element. */
    install(BEFORE_USIM "B3{ A0{ 80 00 81 01 05 } 81 07 67 81 0F 01 02 04 7F " PKG_USIM_ADF "} " AFTER_USIM);
    ended(URDOS_PE_TEMPLATE_NOT_SUPPORTED, 5);
    /* The USIM's optional files before the USIM. */
    install(BEFORE_USIM "B4{ A0{ 81 01 05 } 81 06 67 81 0F 01 02 05 } " USIM AFTER_USIM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 5);
    /* An application before the MF it stands under. */
    install(HEADER USIM SMALL_MF PUK PIN_MF GFM AFTER_USIM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 5);
}

/* A link to another EF of the profile, by a path from the MF in which an application is named by its identifier. */
static void test_template_links(void)
{
    urdos_file_info info;

    empty_card(96u, 24u, 16u);
    install(BEFORE_USIM USIM_5_TO_7("A6{ A1{ C7 04 7F F1 6F 08 } }") AFTER_USIM);
    ended(URDOS_PE_OK, 0);
    info = info_of("ADF/6F09");
    CHECK((info.flags & URDOS_FILE_LINK) != 0u);
    CHECK_EQ_U(info.link, file("ADF/6F08"));
    install(BEFORE_USIM USIM_5_TO_7("A6{ A1{ C7 04 7F F1 6F 0F } }") AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 5);
    install(BEFORE_USIM USIM_5_TO_7("A6{ A1{ C7 03 7F F1 6F } }") AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 5);
    /* A directory is not a link's target, nor linked itself in a template. */
    install(BEFORE_USIM USIM_5_TO_7("A6{ A1{ C7 02 7F F1 } }") AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 5);
    install(HEADER MF_WITH("A2{ A1{ C6 02 01 0A C7 02 7F F0 } }" PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 1);
}

/*
 * A template's BER-TLV file: EF ICE GRAPHICS '4F21' of DF TELECOM's DF GRAPHICS (Annex A), whose
 * file size the profile gives ('X'). TCA v3.4.1, the File type: efFileSize is the reserved file
 * size, maximumFileSize and fileDetails are for BER-TLV files, the objects come concatenated in
 * fillFileContent and "fillFileOffset shall not be used".
 */
#define TELECOM_WITH(header, ice) "B2{ " header " 81 06 67 81 0F 01 02 03 A2{ A1{ C6 02 01 0A } } A9{ A1{ C6 02 01 0A } } AC{ " ice " } } "
#define TELECOM(header) TELECOM_WITH(header, "A1{ 80 01 20 }")
#define ICE "3F00/7F10/5F50/4F21"

static void test_template_ber_tlv(void)
{
    static const struct {
        const char *file;
        unsigned status;
        unsigned element;
    } refused[] = {
        { "", URDOS_PE_BAD_VALUES, 9 },                                 /* no size: "the file creation will fail" */
        { "A1{ 80 01 20 A5{ 84 01 00 } }", URDOS_PE_BAD_VALUES, 9 },    /* a coding other than DER only */
        { "A1{ 80 01 20 A5{ C1 01 FF } }", URDOS_PE_BAD_VALUES, 9 },    /* a pattern for objects */
        { "A1{ 80 01 20 A5{ 86 02 00 40 } }", URDOS_PE_BAD_VALUES, 9 }, /* a leading octet '00' */
        { "A1{ 80 01 20 A5{ 86 01 10 } }", URDOS_PE_BAD_VALUES, 9 },    /* a maximum below the reservation */
        { "A1{ 82 02 41 21 80 01 20 }", URDOS_PE_BAD_VALUES, 9 },       /* another file type than the template's */
        { "A1{ 80 01 20 } 82 01 02", URDOS_PE_INVALID_PARAMETER, 9 },   /* fillFileOffset */
        { "A1{ 80 01 08 } 83 0A 81 08 01 02 03 04 05 06 07 08", URDOS_PE_INVALID_PARAMETER, 9 }, /* beyond the file */
        { "A1{ 80 01 20 } 83 02 01 02", URDOS_PE_BAD_VALUES, 8 },       /* no objects: refused at the end */
        { "A1{ 80 01 20 } 83 08 81 02 01 02 81 02 03 04", URDOS_PE_BAD_VALUES, 8 }, /* a tag twice */
        { "A1{ 80 01 20 } 83 05 81 01 01 FF 82", URDOS_PE_BAD_VALUES, 8 }, /* an octet past the objects */
    };
    urdos_file_info ice;
    size_t i;

    empty_card(96u, 24u, 16u);
    install(BEFORE_GFM TELECOM("A0{ 81 01 09 }") GFM AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(!warned(URDOS_PE_FEATURE_NOT_SUPPORTED, 9));
    CHECK(file("3F00/7F10/5F50") != URDOS_NODE_NONE);
    ice = info_of(ICE);
    CHECK(ice.kind == URDOS_FILE_EF_BER_TLV && ice.size == 32u && ice.reserved == 32u && ice.max_size == 0u);
    CHECK(content_is(ICE, 32, "", 0xFF));
    /* Mandated, it is made all the same: the card has the feature. */
    install(BEFORE_GFM TELECOM("A0{ 80 00 81 01 09 }") GFM AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(file(ICE) != URDOS_NODE_NONE);
    /* A maximum file size, DER coding in so many words, and objects in two pieces of content. */
    install(BEFORE_GFM TELECOM_WITH("A0{ 81 01 09 }", "A1{ 82 02 79 21 80 01 20 A5{ 86 01 40 84 01 01 } } 83 02 81 02 83 04 01 02 83 00") GFM AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    ice = info_of(ICE);
    CHECK(ice.size == 64u && ice.reserved == 32u && ice.max_size == 64u && (ice.flags & URDOS_FILE_SHAREABLE) != 0u);
    CHECK(content_is(ICE, 64, "81 02 01 02 83 00", 0xFF));
    for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        static char text[8192];

        snprintf(text, sizeof(text), BEFORE_GFM TELECOM_WITH("A0{ 81 01 09 }", "%s") GFM AFTER_GFM, refused[i].file);
        install(text);
        ended(refused[i].status, refused[i].element);
    }
    /* EF.IIDF of DF GRAPHICS: a size the profile has to give ('X' in Annex A); an empty File makes no file of no size. */
    install(BEFORE_GFM "B2{ A0{ 81 01 09 } 81 06 67 81 0F 01 02 03 A2{ A1{ C6 02 01 0A } } A9{ A1{ C6 02 01 0A } } AB{ } } " GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 9);
}

/* ---- generic file management (clause 8.3.5) ---- */

static void test_generic(void)
{
    empty_card(96u, 24u, 16u);
    /* "M" for every file: fileDescriptor, fileID, securityAttributesReferenced. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 41 21 83 02 6F 01 80 01 10 } ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 41 21 8B 03 2F 06 01 80 01 10 } ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 83 02 6F 01 8B 03 2F 06 01 80 01 10 } ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    /* An application too: the file system keeps it without an identifier, so only this rule asks for its temporary one. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 78 21 84 10 A0 00 00 00 87 10 04 FF FF FF FF 89 00 00 01 00 8B 01 01 C6 02 01 0A } ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    /* An EF has a size; a directory has a PIN status template and nothing of an EF. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 41 21 83 02 6F 01 8B 03 2F 06 01 } ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    install(BEFORE_GFM GFM_WITH("62{ 82 02 78 21 83 02 7F F0 8B 03 2F 06 01 } ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    install(BEFORE_GFM GFM_WITH("62{ 82 02 78 21 83 02 7F F0 8B 03 2F 06 01 80 01 10 C6 02 01 0A } ") AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 4);
    install(BEFORE_GFM GFM_WITH("62{ 82 04 78 21 00 10 83 02 7F F0 8B 03 2F 06 01 C6 02 01 0A } ") AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 4);
    /* One MF, made first. */
    install(BEFORE_GFM GFM_WITH("62{ 82 02 78 21 83 02 3F 00 8B 01 01 C6 02 01 0A } ") AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 4);
    install(HEADER GFM SMALL_MF PUK PIN_MF AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 4);
    install(HEADER GFM_WITH(PKG_GFM_EF1) SMALL_MF PUK PIN_MF AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 4);
    /* Records: a whole number of them, at least one octet each, at most 254. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 42 21 83 02 6F 02 8B 03 2F 06 01 80 01 10 } ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 04 42 21 00 00 83 02 6F 02 8B 03 2F 06 01 80 01 10 } ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 04 42 21 00 08 83 02 6F 02 8B 03 2F 06 01 80 01 11 } ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 04 42 21 00 01 83 02 6F 02 8B 03 2F 06 01 80 01 FF } ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    /* 300 records: more than the record count of a file can say, not 300 modulo 256. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 04 42 21 00 01 83 02 6F 02 8B 03 2F 06 01 80 02 01 2C } ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 04 46 21 00 01 83 02 6F 02 8B 03 2F 06 01 80 01 FE } ") AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK_EQ_U(info_of("3F00/7FF0/6F02").kind, URDOS_FILE_EF_CYCLIC);
    CHECK_EQ_U(info_of("3F00/7FF0/6F02").record_count, 254);
    /* An SFI the profile gives. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 41 21 83 02 6F 01 8B 03 2F 06 01 80 01 10 88 01 28 } ") AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK_EQ_U(info_of("3F00/7FF0/6F01").sfi_mode, URDOS_SFI_EXPLICIT);
    CHECK_EQ_U(info_of("3F00/7FF0/6F01").sfi, 0x05);
    /* Two files of one identifier in one directory. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF PKG_GFM_EF1 PKG_GFM_EF1) AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    /* Content beyond the file, and content with no file selected. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 41 21 83 02 6F 01 8B 03 2F 06 01 80 01 02 } 81 03 01 02 03 ") AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 4);
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 41 21 83 02 6F 01 8B 03 2F 06 01 80 01 02 } 02 01 03 ") AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 4);
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "81 01 00 ") AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 4);
    /* An operation the module does not have, a list entry that is no SEQUENCE, an element without its list. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "83 01 00 ") AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 4);
    install(BEFORE_GFM "A1{ A0{ 81 01 04 } A1{ 31{ " PKG_GFM_DF "} } } " AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 4);
    install(BEFORE_GFM "A1{ A0{ 81 01 04 } } " AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 4);
}

static void test_generic_paths(void)
{
    empty_card(96u, 24u, 16u);
    /* filePath selects a directory that is there, an application by the identifier its profile gave it; no EF is selected then. */
    install(BEFORE_USIM USIM "A1{ A0{ 81 01 09 } A1{ 30{ 80 02 7F F1 62{ 82 02 41 21 83 02 6F 4A 8B 01 01 80 01 04 } 81 01 55 } } } " AFTER_USIM);
    ended(URDOS_PE_OK, 0);
    CHECK(content_is("ADF/6F4A", 4, "55", 0xFF));
    CHECK_EQ_U(info_of("ADF/6F4A").arr_fid, 0x6F06);
    /* The SFI from '6F50' is EF.THRESHOLD's: "No two files under the same parent shall have the same SFI" (TS 102 221 v18.4 clause 8.3). */
    install(BEFORE_USIM USIM "A1{ A0{ 81 01 09 } A1{ 30{ 80 02 7F F1 62{ 82 02 41 21 83 02 6F 50 8B 01 01 80 01 04 } } } } " AFTER_USIM);
    ended(URDOS_PE_BAD_VALUES, 9);
    /* "length zero for selecting the MF"; a path from the MF does not begin with '3F00' (TS 102 221 v18.4 clause 8.4.2). */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "80 02 3F 00 ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF PKG_GFM_EF1 "80 04 7F F0 6F 01 81 01 00 ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "80 02 7F F9 ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "80 03 7F F0 01 ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "80 02 7F F0 81 01 00 ") AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 4);
    /* The same after an EF was made: filePath selects no EF, so the content has no file. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF PKG_GFM_EF1 "80 02 7F F0 81 01 00 ") AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 4);
    /* An application made by generic file management: under the MF, wherever the profile is. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 78 21 83 02 7F F2 84 10 A0 00 00 00 87 10 04 FF FF FF FF 89 00 00 01 00 8B 01 01 C6 02 01 0A } "
                                          "62{ 82 02 41 21 83 02 6F 01 8B 01 01 80 01 04 } 80 02 7F F0 80 02 7F F2 "
                                          "62{ 82 02 41 21 83 02 6F 03 8B 01 01 80 01 04 } ")
                AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(file("ADF/6F03") != URDOS_NODE_NONE);
    CHECK(file("3F00/7FF0/6F01") == URDOS_NODE_NONE);
    CHECK_EQ_U(info_of("ADF").kind, URDOS_FILE_ADF);
    CHECK_EQ_U(info_of("ADF").parent, urdos_fs_mf(&fs));
    CHECK(content_is("ADF/6F01", 4, "", 0xFF));
}

/* Generic file management: a BER-TLV file it makes; a linked DF it does not (clause 8.2.1). */
static void test_generic_lacking(void)
{
    static const struct {
        const char *ef;
        unsigned status;
        unsigned element;
    } refused[] = {
        { "62{ 82 02 79 21 83 02 6F 03 8B 03 2F 06 01 } ", URDOS_PE_BAD_VALUES, 4 },             /* neither a reservation nor a maximum */
        { "62{ 82 04 79 21 00 10 83 02 6F 03 8B 03 2F 06 01 80 01 10 } ", URDOS_PE_BAD_VALUES, 4 }, /* a record length */
        { "62{ 82 02 79 21 83 02 6F 03 8B 03 2F 06 01 80 01 10 } 02 01 04 ", URDOS_PE_INVALID_PARAMETER, 4 }, /* fillFileOffset */
        { "62{ 82 02 79 21 83 02 6F 03 8B 03 2F 06 01 80 01 10 } 81 02 01 02 ", URDOS_PE_BAD_VALUES, 8 }, /* no objects */
        { "62{ 82 02 41 21 83 02 6F 03 8B 03 2F 06 01 80 01 10 A5{ 86 01 20 } } ", URDOS_PE_INVALID_PARAMETER, 4 }, /* a member of BER-TLV files elsewhere */
    };
    urdos_file_info info;
    size_t i;

    empty_card(96u, 24u, 16u);
    /* A BER-TLV EF '6F03' of 16 octets with one object, its content in two pieces; the EF after it as ever. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 79 21 83 02 6F 03 8B 03 2F 06 01 80 01 10 } 81 02 81 02 81 02 01 02 " PKG_GFM_EF1) AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(!warned(URDOS_PE_FEATURE_NOT_SUPPORTED, 4));
    info = info_of("3F00/7FF0/6F03");
    CHECK(info.kind == URDOS_FILE_EF_BER_TLV && info.size == 16u && info.reserved == 16u && info.max_size == 0u && (info.flags & URDOS_FILE_SHAREABLE) != 0u);
    CHECK(content_is("3F00/7FF0/6F03", 16, "81 02 01 02", 0xFF));
    CHECK(content_is("3F00/7FF0/6F01", 16, "01 02 03 04 FF FF FF FF AA BB", 0xFF));
    /* A link to it is a BER-TLV EF too, with the target's sizes and content ("the settings of the source file", clause 8.3.5). */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 79 21 83 02 6F 03 8B 03 2F 06 01 80 01 10 } 81 02 81 02 81 02 01 02 "
                                "62{ 82 02 79 21 83 02 6F 05 8B 03 2F 06 01 C7 04 7F F0 6F 03 } " PKG_GFM_EF1) AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    info = info_of("3F00/7FF0/6F05");
    CHECK(info.kind == URDOS_FILE_EF_BER_TLV && (info.flags & URDOS_FILE_LINK) != 0u && info.size == 16u && info.reserved == 16u);
    CHECK_EQ_U(info.link, file("3F00/7FF0/6F03"));
    /* A link's proprietaryEFInfo, empty or with a member, is ignored: the source's settings apply. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 79 21 83 02 6F 03 8B 03 2F 06 01 80 01 10 } 81 02 81 02 81 02 01 02 "
                                "62{ 82 02 79 21 83 02 6F 05 8B 03 2F 06 01 A5{ } C7 04 7F F0 6F 03 } " PKG_GFM_EF1) AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    info = info_of("3F00/7FF0/6F05");
    CHECK(info.kind == URDOS_FILE_EF_BER_TLV && (info.flags & URDOS_FILE_LINK) != 0u && info.size == 16u && info.reserved == 16u);
    CHECK_EQ_U(info.link, file("3F00/7FF0/6F03"));
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 79 21 83 02 6F 03 8B 03 2F 06 01 80 01 10 } 81 02 81 02 81 02 01 02 "
                                "62{ 82 02 79 21 83 02 6F 05 8B 03 2F 06 01 A5{ C0 01 40 } C7 04 7F F0 6F 03 } " PKG_GFM_EF1) AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    info = info_of("3F00/7FF0/6F05");
    CHECK((info.flags & URDOS_FILE_LINK) != 0u && info.size == 16u && info.special == info_of("3F00/7FF0/6F03").special);
    /* Its file size is not ignored: forbidden, and refused. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 79 21 83 02 6F 03 8B 03 2F 06 01 80 01 10 } 81 02 81 02 81 02 01 02 "
                                "62{ 82 02 79 21 83 02 6F 05 8B 03 2F 06 01 80 01 10 C7 04 7F F0 6F 03 } " PKG_GFM_EF1) AFTER_GFM);
    ended(URDOS_PE_INVALID_PARAMETER, 4);
    /* A maximum file size and no reservation. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 39 21 83 02 6F 03 8B 03 2F 06 01 A5{ 86 01 20 } } ") AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    info = info_of("3F00/7FF0/6F03");
    CHECK(info.size == 32u && info.reserved == 0u && info.max_size == 32u && (info.flags & URDOS_FILE_SHAREABLE) == 0u);
    for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        static char text[8192];

        snprintf(text, sizeof(text), BEFORE_GFM GFM_WITH(PKG_GFM_DF "%s") AFTER_GFM, refused[i].ef);
        install(text);
        ended(refused[i].status, refused[i].element);
    }
    /* Mandated, it is made. */
    install(BEFORE_GFM "A1{ A0{ 80 00 81 01 04 } A1{ 30{ " PKG_GFM_DF "62{ 82 02 79 21 83 02 6F 03 8B 03 2F 06 01 80 01 10 } } } } " AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(file("3F00/7FF0/6F03") != URDOS_NODE_NONE);
}

/*
 * ---- DF links (clause 8.3.5, "Create DF Link", coverage C5) ---- A DF that names a DF
 * made before it: its own identifier, access rule and life cycle; the named DF's file
 * descriptor, PIN status template and files. linkPath M, dfName and pinStatusTemplateDO F.
 */
#define LINK_DF(descriptor, fid, path) "80 00 62{ 82 02 " descriptor " 83 02 " fid " 8B 01 0D C7 02 " path " } "

static void test_df_links(void)
{
    static const struct {
        const char *link;
        unsigned status;
    } refused[] = {
        { "80 00 62{ 82 02 78 21 83 02 7F A1 8B 01 0D C6 02 01 0A C7 02 7F F0 } ", URDOS_PE_INVALID_PARAMETER },  /* its own PIN template */
        { "80 00 62{ 82 02 78 21 83 02 7F A1 84 05 A0 00 00 00 01 8B 01 0D C7 02 7F F0 } ", URDOS_PE_INVALID_PARAMETER }, /* a name: an ADF */
        { "80 00 62{ 82 02 78 21 83 02 7F A1 8B 01 0D C7 04 7F F0 6F 01 } ", URDOS_PE_BAD_VALUES },                 /* an EF named */
        { "80 00 62{ 82 02 78 21 83 02 7F A1 8B 01 0D C7 02 7F 99 } ", URDOS_PE_BAD_VALUES },                       /* nothing named */
        { "80 00 62{ 82 02 78 21 83 02 7F A1 8B 01 0D C7 03 7F F0 01 } ", URDOS_PE_BAD_VALUES },                    /* half an identifier */
        { "80 00 62{ 82 02 78 21 83 02 7F F0 8B 01 0D C7 02 7F F0 } ", URDOS_PE_BAD_VALUES },                       /* the identifier taken */
        { "80 00 62{ 82 02 78 21 83 02 3F 00 8B 01 0D C7 02 7F F0 } ", URDOS_PE_INVALID_PARAMETER },                /* the MF a link */
        { "80 02 7F F0 62{ 82 02 78 21 83 02 5F 11 8B 01 0D C7 02 7F F0 } ", URDOS_PE_BAD_VALUES },                 /* its own DF: a cycle */
    };
    urdos_file_info info;
    size_t i;

    empty_card(96u, 24u, 16u);
    /* TCA test case 8.2.3.9's shape: DF '7FF0' with two EFs, then under the MF the link '7FA1' to it, and an EF made beneath the link. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF PKG_GFM_EF1 PKG_GFM_EF2 LINK_DF("78 21", "7F A1", "7F F0")
                                "62{ 82 02 41 21 83 02 6F 05 8B 03 2F 06 01 80 01 04 } 81 02 C1 C2 ") AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK(!warned(URDOS_PE_FEATURE_NOT_SUPPORTED, 4));
    info = info_of("3F00/7FA1");
    CHECK(info.kind == URDOS_FILE_DF && (info.flags & URDOS_FILE_LINK) != 0u && info.fid == 0x7FA1u && info.parent == file("3F00"));
    CHECK_EQ_U(info.link, file("3F00/7FF0"));
    CHECK(info.arr_fid == 0x2F06u && info.arr_record == 0x0Du && (info.flags & URDOS_FILE_SHAREABLE) != 0u);
    /* Its files are the named DF's, the one made beneath the link among them; its PIN status template is the named DF's. */
    CHECK_EQ_U(file("3F00/7FA1/6F01"), file("3F00/7FF0/6F01"));
    CHECK(file("3F00/7FA1/6F02") != URDOS_NODE_NONE && file("3F00/7FA1/6F02") == file("3F00/7FF0/6F02"));
    CHECK(content_is("3F00/7FA1/6F01", 16, "01 02 03 04 FF FF FF FF AA BB", 0xFF));
    CHECK(file("3F00/7FF0/6F05") != URDOS_NODE_NONE && info_of("3F00/7FF0/6F05").parent == file("3F00/7FF0"));
    CHECK(content_is("3F00/7FA1/6F05", 4, "C1 C2", 0xFF));
    CHECK(pin_refs_are("3F00/7FA1", "01 0A"));
    /* The named DF's file descriptor, whatever the link's says (TCA test case 8.2.3.40: '3821' to a shareable DF). */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF PKG_GFM_EF1 PKG_GFM_EF2 LINK_DF("38 21", "7F A1", "7F F0")) AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK((info_of("3F00/7FA1").flags & URDOS_FILE_SHAREABLE) != 0u);
    install(BEFORE_GFM GFM_WITH("62{ 82 02 38 21 83 02 7F F0 8B 03 2F 06 01 C6 02 01 0A } " LINK_DF("78 21", "7F A1", "7F F0")) AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK((info_of("3F00/7FA1").flags & (URDOS_FILE_SHAREABLE | URDOS_FILE_LINK)) == URDOS_FILE_LINK);
    /* A link to a link names the first DF; a link in a DF, to a DF beside it. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF PKG_GFM_EF1 LINK_DF("78 21", "7F A1", "7F F0") LINK_DF("78 21", "7F A2", "7F A1")
                                "80 00 62{ 82 02 78 21 83 02 7F F3 8B 03 2F 06 01 C6 02 01 0A } "
                                "80 02 7F F0 62{ 82 02 78 21 83 02 5F 10 8B 01 0D C7 02 7F F3 } ") AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK_EQ_U(info_of("3F00/7FA2").link, file("3F00/7FF0"));
    CHECK_EQ_U(info_of("3F00/7FF0/5F10").link, file("3F00/7FF3"));
    /* A link in '7FF0' to a link that names '7FF0' names its own directory: a cycle, refused. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF PKG_GFM_EF1 LINK_DF("78 21", "7F A1", "7F F0")
                                "80 02 7F F0 62{ 82 02 78 21 83 02 5F 10 8B 01 0D C7 02 7F A1 } ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    CHECK_EQ_U(file("3F00/7FA2/6F01"), file("3F00/7FF0/6F01"));
    /* Mandated, it is made: no feature-not-supported any more (TCA test case 8.2.3.9's PE is mandated). */
    install(BEFORE_GFM "A1{ A0{ 80 00 81 01 04 } A1{ 30{ " PKG_GFM_DF PKG_GFM_EF1 LINK_DF("78 21", "7F A1", "7F F0") "} } } " AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK_EQ_U(file("3F00/7FA1/6F01"), file("3F00/7FF0/6F01"));
    /* A link to a DF above the one it stands in: a cycle, refused. */
    install(BEFORE_GFM GFM_WITH(PKG_GFM_DF "62{ 82 02 78 21 83 02 5F 10 8B 01 0D C6 02 01 0A } 62{ 82 02 78 21 83 02 5F 11 8B 01 0D C7 02 7F F0 } ") AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 4);
    /* What the table forbids or the card cannot name, each refused by the element and nothing left. */
    for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        static char text[8192];

        snprintf(text, sizeof(text), BEFORE_GFM GFM_WITH(PKG_GFM_DF PKG_GFM_EF1 "%s") AFTER_GFM, refused[i].link);
        install(text);
        ended(refused[i].status, 4);
    }
    /* An ADF is reached by its name and is no DF to name (the USIM's temporary identifier '7FF1'). */
    install(BEFORE_AKA AKA "A1{ A0{ 81 01 10 } A1{ 30{ 62{ 82 02 78 21 83 02 7F A1 8B 01 0D C7 02 7F F1 } } } } " END);
    ended(URDOS_PE_BAD_VALUES, 0x10);
}

/*
 * ---- PINs shared between directories (clause 8.5.1, pinCodes filePath; coverage C5) ----
 * A DF made after the USIM names the local PIN '81'; its PIN codes are the ADF USIM's by the path '7FF1', its temporary
 * identifier. One PIN, found from both.
 */
#define DF_LOCAL "A1{ A0{ 81 01 10 } A1{ 30{ 62{ 82 02 78 21 83 02 7F E0 8B 03 2F 06 01 C6 03 01 81 0A } } } } "
#define SHARE(path) "A2{ A0{ 80 00 81 01 11 } A1{ 81 " path " } } "

static void test_shared_pins(void)
{
    urdos_file_info info;
    urdos_pin pin;

    empty_card(96u, 24u, 16u);
    install(BEFORE_AKA AKA DF_LOCAL SHARE("02 7F F1") END);
    ended(URDOS_PE_OK, 0);
    pin = urdos_fs_pin_find(&fs, URDOS_SECRET_PIN, 0x81u, file("3F00/7FE0"));
    CHECK(pin != URDOS_PIN_NONE);
    CHECK_EQ_U(pin, urdos_fs_pin_find(&fs, URDOS_SECRET_PIN, 0x81u, file("ADF")));
    info = info_of("3F00/7FE0");
    CHECK((info.flags & URDOS_FILE_SHARES_PINS) != 0u && info.link == file("ADF"));
    CHECK_EQ_U(fs.pin_count, PKG_SMALL_PINS);
    /*
     * A DF link first in the element is no PIN context (its PINs are the DF's it names): the codes after the element are
     * for '7FE0', the first DF of its own it made, as tools/upp2prov.py reads it.
     */
    install(BEFORE_AKA AKA "A1{ A0{ 81 01 10 } A1{ 30{ 62{ 82 02 78 21 83 02 7F E0 8B 03 2F 06 01 C6 03 01 81 0A } 80 00 "
            "62{ 82 02 78 21 83 02 7F A1 8B 01 0D C7 02 7F E0 } } } } " SHARE("02 7F F1") END);
    ended(URDOS_PE_OK, 0);
    CHECK((info_of("3F00/7FE0").flags & URDOS_FILE_SHARES_PINS) != 0u && (info_of("3F00/7FA1").flags & URDOS_FILE_SHARES_PINS) == 0u);
    install(BEFORE_AKA AKA "A1{ A0{ 81 01 10 } A1{ 30{ 62{ 82 02 78 21 83 02 7F A1 8B 01 0D C7 02 7F F0 } 80 00 "
            "62{ 82 02 78 21 83 02 7F E0 8B 03 2F 06 01 C6 03 01 81 0A } } } } " SHARE("02 7F F1") END);
    ended(URDOS_PE_OK, 0);
    CHECK((info_of("3F00/7FE0").flags & URDOS_FILE_SHARES_PINS) != 0u && info_of("3F00/7FE0").link == file("ADF"));
    CHECK((info_of("3F00/7FA1").flags & URDOS_FILE_SHARES_PINS) == 0u && info_of("3F00/7FA1").link == file("3F00/7FF0"));
    /* Without the codes the DF names a PIN that is nowhere: pin-code-missing, by the element that made it. */
    install(BEFORE_AKA AKA DF_LOCAL END);
    ended(URDOS_PE_PIN_CODE_MISSING, 0x10);
    /* A path to nothing, to an EF, to the MF (whose PINs are every directory's already): bad values. */
    install(BEFORE_AKA AKA DF_LOCAL SHARE("02 7F 99") END);
    ended(URDOS_PE_BAD_VALUES, 0x11);
    install(BEFORE_AKA AKA DF_LOCAL SHARE("04 7F F1 6F 07") END);
    ended(URDOS_PE_BAD_VALUES, 0x11);
    install(BEFORE_AKA AKA DF_LOCAL SHARE("00") END);
    ended(URDOS_PE_BAD_VALUES, 0x11);
    install(BEFORE_AKA AKA DF_LOCAL SHARE("03 7F F1 00") END);
    ended(URDOS_PE_BAD_VALUES, 0x11);
    /* A directory that names itself. */
    install(BEFORE_AKA AKA DF_LOCAL SHARE("02 7F E0") END);
    ended(URDOS_PE_BAD_VALUES, 0x11);
    /* "The use of this PE shall be unique for one PIN Context": shared, then codes of its own. */
    install(BEFORE_AKA AKA DF_LOCAL SHARE("02 7F F1") "A2{ A0{ 80 00 81 01 12 } A1{ A0{ " PKG_PIN_LOCAL "} } } " END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 0x12);
    /* The PIN context of the MF shares nothing. */
    install(HEADER SMALL_MF PUK "A2{ A0{ 80 00 81 01 03 } A1{ 81 02 3F 00 } } " GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 3);
}

/* ---- PIN codes and PUK codes (clauses 8.5.1 and 8.5.2) ---- */

static void test_pin_codes(void)
{
    urdos_pin_info pin;

    empty_card(96u, 24u, 16u);
    /* "Within the PE-PINCodes sent in the context of the MF only global PIN key references shall be used. For PINs in any ADF/DF only local PINs". */
    install(HEADER SMALL_MF PUK PIN_MF_WITH(PKG_PIN_1 PKG_PIN_ADM1 "30{ 80 02 00 81 81 08 31 31 31 31 31 31 31 31 } ") GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 3);
    install(BEFORE_USIM USIM PIN_USIM_WITH(PKG_PIN_LOCAL "30{ 80 01 02 81 08 31 31 31 31 31 31 31 31 } ") AKA END);
    ended(URDOS_PE_BAD_VALUES, 6);
    /* "In case a PUKKeyReferenceValue is defined the related PUKKeyReferenceValue shall exist within the PE-PUKCodes list." */
    install(HEADER SMALL_MF PUK PIN_MF_WITH("30{ 80 01 01 81 08 31 32 33 34 FF FF FF FF 82 01 02 } " PKG_PIN_ADM1) GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 3);
    install(HEADER SMALL_MF PIN_MF PUK GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 3);
    /* pinAttributes: three bits, the rest RFU; attempts in the high half, those left in the low half. */
    install(HEADER SMALL_MF PUK PIN_MF_WITH("30{ 80 01 01 81 08 31 32 33 34 FF FF FF FF 83 01 08 } " PKG_PIN_ADM1) GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 3);
    install(HEADER SMALL_MF PUK PIN_MF_WITH("30{ 80 01 01 81 08 31 32 33 34 FF FF FF FF 83 01 00 84 01 52 } " PKG_PIN_ADM1) GFM AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    pin = secret(URDOS_SECRET_PIN, 0x01, "3F00");
    CHECK_EQ_U(pin.flags, 0);
    CHECK_EQ_U(pin.tries_max, 5);
    CHECK_EQ_U(pin.tries_left, 2);
    install(HEADER SMALL_MF PUK PIN_MF_WITH("30{ 80 01 01 81 08 31 32 33 34 FF FF FF FF 84 01 34 } " PKG_PIN_ADM1) GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 3);
    install(HEADER SMALL_MF PUK PIN_MF_WITH("30{ 80 01 01 81 08 31 32 33 34 FF FF FF FF 84 01 03 } " PKG_PIN_ADM1) GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 3);
    /* A value of eight octets, a key reference of the module's list, both given, the members in order. */
    install(HEADER SMALL_MF PUK PIN_MF_WITH("30{ 80 01 01 81 07 31 32 33 34 FF FF FF } " PKG_PIN_ADM1) GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 3);
    install(HEADER SMALL_MF PUK PIN_MF_WITH(PKG_PIN_1 PKG_PIN_ADM1 "30{ 80 01 09 81 08 31 31 31 31 31 31 31 31 } ") GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 3);
    install(HEADER SMALL_MF PUK PIN_MF_WITH(PKG_PIN_1 "30{ 80 01 0A } ") GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 3);
    install(HEADER SMALL_MF PUK PIN_MF_WITH(PKG_PIN_1 "30{ 81 08 35 35 35 35 35 35 35 35 80 01 0A } ") GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 3);
    /* "For every value defined in PINKeyReferenceValue only one entry may be included per PE-PINCodes." */
    install(HEADER SMALL_MF PUK PIN_MF_WITH(PKG_PIN_1 PKG_PIN_ADM1 PKG_PIN_ADM1) GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 3);
    /* One element of codes for a directory, after the directory, with at least one code. */
    install(HEADER SMALL_MF PUK PIN_MF PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 3);
    install(HEADER PIN_MF SMALL_MF PUK GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 3);
    install(HEADER SMALL_MF PUK PIN_MF_WITH("") GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 3);
}

static void test_pin_code_missing(void)
{
    empty_card(96u, 24u, 16u);
    /* A local PIN the directory names and no codes create: found at the end, by the element that made the directory. */
    install(BEFORE_USIM USIM AKA END);
    ended(URDOS_PE_PIN_CODE_MISSING, 5);
    /* Codes for the directory that leave one of its local PINs out. */
    install(BEFORE_USIM USIM PIN_USIM_WITH("30{ 80 02 00 82 81 08 31 32 33 34 FF FF FF FF } ") AKA END);
    ended(URDOS_PE_PIN_CODE_MISSING, 6);
    /* A directory that names a global PIN that is not there, but for the element that makes the MF. */
    install(BEFORE_USIM USIM_ADF("A2{ A1{ 83 02 7F F1 84 10 " PKG_USIM_AID " C6 03 01 81 0B } }") AFTER_USIM);
    ended(URDOS_PE_PIN_CODE_MISSING, 5);
    CHECK(report.status[report.count - 1u].with_offset && report.status[report.count - 1u].offset < package_len - 9u);
    install(HEADER MF_WITH("A2{ A1{ C6 03 01 0A 0B } }" PKG_MF_ICCID PKG_MF_DIR PKG_MF_ARR) PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_PIN_CODE_MISSING, 3);
}

static void test_puk_codes(void)
{
    empty_card(96u, 24u, 16u);
    /* "Any PUKKeyReferenceValue shall only be defined once", one element of them, at an MF. */
    install(HEADER SMALL_MF PUK PUK PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 2);
    install(HEADER PUK SMALL_MF PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 2);
    install(HEADER SMALL_MF "A3{ A0{ 80 00 81 01 02 } A1{ 30{ 80 01 01 81 08 31 32 33 34 35 36 37 38 } 30{ 80 01 01 81 08 31 32 33 34 35 36 37 38 } } } "
                PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 2);
    install(HEADER SMALL_MF "A3{ A0{ 80 00 81 01 02 } A1{ 30{ 80 01 09 81 08 31 32 33 34 35 36 37 38 } } } " PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 2);
    install(HEADER SMALL_MF "A3{ A0{ 80 00 81 01 02 } A1{ 30{ 80 01 01 81 09 31 32 33 34 35 36 37 38 39 } } } " PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_BAD_VALUES, 2);
    install(HEADER SMALL_MF "A3{ A0{ 80 00 81 01 02 } A1{ 30{ 80 01 01 81 08 31 32 33 34 35 36 37 38 82 01 53 } } } " PIN_MF GFM AFTER_GFM);
    ended(URDOS_PE_OK, 0);
    CHECK_EQ_U(secret(URDOS_SECRET_PUK, 0x01, "3F00").tries_max, 5);
    CHECK_EQ_U(secret(URDOS_SECRET_PUK, 0x01, "3F00").tries_left, 3);
}

/* ---- the parameters of an authentication algorithm (clause 8.4.2) ---- */

#define TUAK_TOPC "BD 04 D9 53 0E 87 51 3C 5D 83 7A C2 AD 95 46 23 A8 E2 33 0C 11 53 05 A7 3E B4 5D 1F 40 CC CB FF"

static void test_package_aka(void)
{
    static char text[8192];
    static char numbers[1024];
    urdos_object object;
    urdos_object_info info;

    empty_card(96u, 24u, 16u);
    /* Milenage takes a key and an OPc of 128 bits. */
    install(BEFORE_AKA AKA_WITH("A1{ 80 01 01 81 01 01 82 0F 46 5B 5C E8 B1 99 B4 9F AA 5F 0A 2E E2 38 A6 83 10 " PKG_MILENAGE_OPC " } ", "") END);
    ended(URDOS_PE_BAD_VALUES, 7);
    install(BEFORE_AKA AKA_WITH("A1{ 80 01 01 81 01 01 82 10 " PKG_MILENAGE_K " 83 11 " PKG_MILENAGE_OPC " 00 } ", "") END);
    ended(URDOS_PE_BAD_VALUES, 7);
    /* Tuak: a key of 128 or 256 bits and a TOPc of 256 (3GPP TS 35.233 v19 clause 6.3, test set 1). */
    install(BEFORE_AKA AKA_WITH("A1{ 80 01 02 81 01 00 82 10 AB AB AB AB AB AB AB AB AB AB AB AB AB AB AB AB 83 20 " TUAK_TOPC " } ", "") END);
    ended(URDOS_PE_OK, 0);
    object = urdos_fs_object_find(&fs, URDOS_OBJECT_AKA, file("3F00/ADF"));
    CHECK(object != URDOS_OBJECT_NONE && urdos_fs_object_info(&fs, object, &info));
    CHECK_EQ_U(info.variant, URDOS_AKA_TUAK);
    install(BEFORE_AKA AKA_WITH("A1{ 80 01 02 81 01 00 82 10 AB AB AB AB AB AB AB AB AB AB AB AB AB AB AB AB 83 10 " PKG_MILENAGE_OPC " } ", "") END);
    ended(URDOS_PE_BAD_VALUES, 7);
    /* The test algorithm: its OPc "ignored", and so the limit on authentications. */
    install(BEFORE_AKA AKA_WITH("A1{ 80 01 03 81 01 01 82 10 " PKG_MILENAGE_K " 83 00 86 03 01 00 00 } ", "") END);
    ended(URDOS_PE_OK, 0);
    CHECK(urdos_fs_object_find(&fs, URDOS_OBJECT_AUTH_COUNT, file("3F00")) == URDOS_OBJECT_NONE);
    /* An algorithm the module does not name; members missing or out of order; a configuration that is neither. */
    install(BEFORE_AKA AKA_WITH("A1{ 80 01 04 81 01 01 82 10 " PKG_MILENAGE_K " 83 10 " PKG_MILENAGE_OPC " } ", "") END);
    ended(URDOS_PE_FEATURE_NOT_SUPPORTED, 7);
    install(BEFORE_AKA AKA_WITH("A1{ 80 01 01 81 01 01 82 10 " PKG_MILENAGE_K " } ", "") END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 7);
    install(BEFORE_AKA AKA_WITH("A1{ 81 01 01 80 01 01 82 10 " PKG_MILENAGE_K " 83 10 " PKG_MILENAGE_OPC " } ", "") END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 7);
    install(BEFORE_AKA AKA_WITH("A2{ 80 01 01 } ", "") END);
    ended(URDOS_PE_INVALID_PARAMETER, 7);
    install(BEFORE_AKA AKA_WITH("A1{ 80 01 01 81 02 01 00 82 10 " PKG_MILENAGE_K " 83 10 " PKG_MILENAGE_OPC " } ", "") END);
    ended(URDOS_PE_BAD_VALUES, 7);
    /* "The parameters are for the application whose files came before them", once. */
    install(BEFORE_USIM AKA USIM PIN_USIM END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 7);
    install(BEFORE_AKA AKA AKA END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 7);
    /* The rules for sequence numbers: sizes of the module. */
    install(BEFORE_AKA AKA_WITH(PKG_AKA_MILENAGE, "82 01 0A 83 06 00 00 00 00 00 20 84 06 00 00 00 00 00 30 ") END);
    ended(URDOS_PE_OK, 0);
    install(BEFORE_AKA AKA_WITH(PKG_AKA_MILENAGE, "82 02 00 0A ") END);
    ended(URDOS_PE_BAD_VALUES, 7);
    install(BEFORE_AKA AKA_WITH(PKG_AKA_MILENAGE, "83 05 00 00 00 00 20 ") END);
    ended(URDOS_PE_BAD_VALUES, 7);
    /* sqnInit: 32 numbers of six octets, or none. */
    numbers[0] = '\0';
    for (unsigned i = 0; i < 32u; i++) {
        (void)snprintf(numbers + strlen(numbers), sizeof(numbers) - strlen(numbers), "04 06 00 00 00 00 00 %02X ", i);
    }
    (void)snprintf(text, sizeof(text), "%s%s%s", BEFORE_AKA "A4{ A0{ 80 00 81 01 07 } A1{ " PKG_AKA_MILENAGE "} A5{ ", numbers, "} } " END);
    install(text);
    ended(URDOS_PE_OK, 0);
    (void)snprintf(text, sizeof(text), "%s%.*s%s", BEFORE_AKA "A4{ A0{ 80 00 81 01 07 } A1{ " PKG_AKA_MILENAGE "} A5{ ", (int)(strlen(numbers) - 24u),
                   numbers, "} } " END);
    install(text);
    ended(URDOS_PE_BAD_VALUES, 7);
    install(BEFORE_AKA AKA_WITH(PKG_AKA_MILENAGE, "A5{ 04 05 00 00 00 00 00 } ") END);
    ended(URDOS_PE_BAD_VALUES, 7);
    /* One number of five octets among 32. */
    (void)snprintf(text, sizeof(text), "%s%.*s%s", BEFORE_AKA "A4{ A0{ 80 00 81 01 07 } A1{ " PKG_AKA_MILENAGE "} A5{ ", (int)(strlen(numbers) - 24u),
                   numbers, "04 05 00 00 00 00 00 } } " END);
    install(text);
    ended(URDOS_PE_BAD_VALUES, 7);
    /* ssimParameters: "shall be provided only in the context of SSIM" (the card has SSIMs; this is a USIM). */
    install(BEFORE_AKA AKA_WITH(PKG_AKA_MILENAGE, "A6{ 80 01 00 } ") END);
    ended(URDOS_PE_INVALID_PARAMETER, 7);
}

/*
 * A second USIM, whose parameters are the first one's by mapping (clause 8.4.2,
 * mappingParameter), and a limit on authentications given twice.
 */
#define USIM2_AID "A0 00 00 00 87 10 02 FF FF FF FF 89 00 00 02 00"
#define USIM2                                                                                                         \
    "B3{ A0{ 80 00 81 01 0C } 81 06 67 81 0F 01 02 04 A2{ A1{ 83 02 7F F2 84 10 " USIM2_AID " C6 03 01 81 0A } } "     \
    PKG_USIM_IMSI PKG_USIM_ARR PKG_USIM_UST PKG_USIM_REST "} "                                                         \
    "A2{ A0{ 80 00 81 01 0D } A1{ A0{ " PKG_PIN_LOCAL "} } } "
#define AKA2(configuration) "A4{ A0{ 80 00 81 01 0E } A1{ " configuration "} } "

static void test_package_aka_mapping(void)
{
    empty_card(96u, 24u, 16u);
    install(BEFORE_AKA AKA USIM2 AKA2("A0{ 80 01 00 81 10 " PKG_USIM_AID " } ") END);
    ended(URDOS_PE_OK, 0);
    CHECK(urdos_fs_object_find(&fs, URDOS_OBJECT_AKA, file("3F00/ADF2")) != URDOS_OBJECT_NONE);
    /* "The source of the mapping shall be provided before it can be referenced", is another application, RFU bits 0 but b1 (UX-97). */
    install(BEFORE_AKA AKA USIM2 AKA2("A0{ 80 01 07 81 10 " PKG_USIM_AID " } ") END); ended(URDOS_PE_OK, 0);
    install(BEFORE_AKA USIM2 AKA2("A0{ 80 01 00 81 10 " PKG_USIM_AID " } ") AKA END);
    ended(URDOS_PE_BAD_VALUES, 14);
    install(BEFORE_AKA AKA USIM2 AKA2("A0{ 80 01 00 81 10 " USIM2_AID " } ") END);
    ended(URDOS_PE_BAD_VALUES, 14);
    install(BEFORE_AKA AKA USIM2 AKA2("A0{ 80 01 08 81 10 " PKG_USIM_AID " } ") END);
    ended(URDOS_PE_BAD_VALUES, 14);
    install(BEFORE_AKA AKA USIM2 AKA2("A0{ 80 01 00 } ") END);
    ended(URDOS_PE_INVALID_REQUEST_FORMAT, 14);
    /* The profile's limit on authentications is one. */
    install(BEFORE_AKA AKA USIM2 AKA2(PKG_AKA_MILENAGE) END);
    ended(URDOS_PE_BAD_VALUES, 14);
}

/* ---- room ---- */

static void test_room(void)
{
    /* A card with room for fewer files than the profile has. */
    empty_card(20u, 24u, 16u);
    install(PKG_SMALL);
    ended(URDOS_PE_NOT_ENOUGH_MEMORY, 5);
    empty_card(96u, 3u, 16u);
    install(PKG_SMALL);
    ended(URDOS_PE_NOT_ENOUGH_MEMORY, 6);
    empty_card(96u, 24u, 2u);
    install(PKG_SMALL);
    ended(URDOS_PE_NOT_ENOUGH_MEMORY, 7);
}

void test_pkg_files(void)
{
    test_small_profile();
    test_umpc();
    test_service_tables();
    test_application_by_gfm();
    test_os_files_skipped();
    test_figure_2();
    test_template_changes();
    test_template_members();
    test_template_links();
    test_template_ber_tlv();
    test_generic();
    test_generic_paths();
    test_generic_lacking();
    test_df_links();
    test_shared_pins();
    test_pin_codes();
    test_pin_code_missing();
    test_puk_codes();
    test_package_aka();
    test_package_aka_mapping();
    test_room();
}
