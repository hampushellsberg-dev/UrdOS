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
 * UrdOS tests: the security domains, their key sets and the RFM instances a profile package brings
 * (core/src/pkg_sd.c, core/src/sd.c). TCA eUICC Profile Package v3.4.1 clauses 8.6 and 8.8, with the rules.
 *
 * Every case is the small profile of pkg_text.h with a security domain and an RFM instance added before its end, one
 * thing changed. Each is installed twice, whole and octet by octet, on a storage whose transaction is real: both have to
 * end the same and leave the same storage, and a refused one has to leave the storage as it found it.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "vectors/sd_keys.inc"
#include "pkg_text.h"
#include "internal.h"
#include "lwm2m.h"
#include "urdos/domain.h"
#include "urdos/package.h"
#include "urdos/sd.h"
#include "urdos/wipe.h"

/* ---- a storage whose transaction is real, and whose writes can be made to fail ---- */

static uint8_t memory[65536];
static uint8_t shadow[sizeof(memory)];
static uint8_t empty_image[sizeof(memory)];
static uint8_t after_whole[sizeof(memory)];
static long writes_left = -1; /* -1: every write succeeds */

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
    if (at > sizeof(memory) || len > sizeof(memory) - at || writes_left == 0) {
        return false;
    }
    if (writes_left > 0) {
        writes_left--;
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

static void empty_card(uint16_t objects)
{
    urdos_fs empty;

    memset(memory, 0, sizeof(memory));
    writes_left = -1;
    CHECK_EQ_U(urdos_fs_format(&empty, &plain, 64u, 16u, objects), URDOS_FS_OK);
    memcpy(empty_image, memory, sizeof(memory));
}

/* ---- an installation, whole and octet by octet ---- */

static urdos_fs fs; /* what the last installation left, for the checks */
static urdos_install installation;
static urdos_install_report report;
static bool installed;
static long write_limit = -1;
/* The platform's file system handed to the installation (the ISD-A's AID), NULL for a card without one. */
static const urdos_fs *platform_for_run;

static void run(const uint8_t *package, size_t len, size_t piece)
{
    static urdos_fs card;
    size_t at = 0;
    bool goes_on = true;

    memcpy(memory, empty_image, sizeof(memory));
    writes_left = -1;
    CHECK_EQ_U(urdos_fs_mount(&card, &storage), URDOS_FS_OK);
    writes_left = write_limit;
    urdos_install_begin(&installation, &card);
    installation.platform_fs = platform_for_run;
    while (at < len && goes_on) {
        size_t take = (piece == 0u || piece > len - at) ? len - at : piece;

        goes_on = urdos_install_feed(&installation, &package[at], take);
        at += take;
    }
    installed = urdos_install_finish(&installation);
    writes_left = -1;
    report = *urdos_install_result(&installation);
}

/* Whether the bytes are anywhere in the installation's own record. */
static bool in_record(const uint8_t *bytes, size_t len)
{
    const uint8_t *record = (const uint8_t *)&installation;
    size_t i;

    for (i = 0u; i + len <= sizeof(installation); i++) {
        if (memcmp(&record[i], bytes, len) == 0) {
            return true;
        }
    }
    return false;
}

static void install(const char *text)
{
    static uint8_t package[16384];
    static urdos_install_report whole;
    size_t len = pkg_text(text, package, sizeof(package));
    bool whole_installed;

    CHECK(len > 0u);
    run(package, len, 0);
    whole = report;
    whole_installed = installed;
    memcpy(after_whole, memory, sizeof(memory));
    run(package, len, 1);
    CHECK(installed == whole_installed);
    CHECK(memcmp(&report, &whole, sizeof(report)) == 0);
    CHECK(memcmp(memory, after_whole, sizeof(memory)) == 0);
    if (!installed) {
        CHECK(memcmp(memory, empty_image, sizeof(memory)) == 0);
    }
    CHECK_EQ_U(urdos_fs_mount(&fs, &storage), URDOS_FS_OK);
}

static void good(const char *text)
{
    install(text);
    CHECK(installed);
    if (!installed && report.count > 0u) {
        fprintf(stderr, "  refused with %u at element %u\n", (unsigned)report.status[report.count - 1u].status,
                (unsigned)report.status[report.count - 1u].identification);
    }
}

/* Refused with this status at this element. */
static void refused(const char *text, unsigned status, unsigned element)
{
    install(text);
    CHECK(!installed && report.aborted && report.count > 0u);
    if (report.count == 0u) {
        return;
    }
    CHECK_EQ_U(report.status[report.count - 1u].status, status);
    CHECK_EQ_U(report.status[report.count - 1u].identification, element);
}

/* ---- the profile ---- */

#define BEFORE PKG_SMALL_HEADER PKG_SMALL_MF PKG_SMALL_PUK PKG_SMALL_PIN_MF PKG_SMALL_GFM PKG_SMALL_USIM PKG_SMALL_PIN_USIM PKG_SMALL_AKA
#define END PKG_SMALL_END
#define SD_ELEMENT 9u
#define RFM_ELEMENT 10u

#define LOAD_AID "4F 07 A0 00 00 01 51 53 50 "
#define CLASS_AID "4F 08 A0 00 00 01 51 53 50 41 "
#define MNO_AID_OCTETS 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00
#define MNO_AID "4F 08 A0 00 00 01 51 00 00 00 "
#define SECOND_AID "4F 08 A0 00 00 01 51 00 00 01 "
#define PRIVILEGES "82 03 82 DC 00 "
/*
 * A supplementary domain's: Security Domain and Trusted Path (the TCA v3.4.1 SSD example, page 137). Not the MNO-SD's
 * '82 DC 00': CVM Management "SHALL be unique within a Profile" (SGP.02 v4.2 Annex C, urdos/privilege.h).
 */
#define SSD_PRIVILEGES "82 03 80 80 00 "
#define LCS "83 01 0F "
#define C9 "C9 0D 81 02 80 00 82 01 F0 83 01 F0 87 01 F0 "
/*
 * applicationParameters with a UICC Toolkit Application specific parameters field (TS 102 226 v19 clause
 * 8.2.1.3.2.2.1): priority, timers, text length, no menu entry, channels, no MSL, no TAR, services.
 */
#define TOOLKIT_NONE "EA{ 80 08 01 00 00 00 00 00 00 00 } "
/* The same with Minimum SPI1 '12' and the TARs given. */
#define TOOLKIT_WITH(tar_len, tars) "EA{ 80 " tar_len " 01 00 01 01 00 00 02 02 01 12 " tars " 00 } "
#define INSTANCE_WITH(members) "A1{ " members "} "
#define INSTANCE INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES LCS C9)
#define KEY_OCTETS 0xC3, 0xA5, 0x5A, 0x3C, 0x96, 0x69, 0x0F, 0xF0, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0
#define KEY_DATA "C3 A5 5A 3C 96 69 0F F0 12 34 56 78 9A BC DE F0"
#define DES_DATA "01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10"
#define COMPONENT(type, data, mac) "30{ 80 01 " type " 86{ " data " } " mac "} "
#define KEY_WITH(members) "30{ " members "} "
#define KEY(id, version, counter, components) KEY_WITH("95 01 18 82 01 " id " 83 01 " version " " counter "30{ " components "} ")
#define AES(id) KEY(id, "02", "", COMPONENT("88", KEY_DATA, ""))
#define KEYS_WITH(keys) "A2{ " keys "} "
#define KEYS KEYS_WITH(AES("01") AES("02"))
#define SD_HEADER "A0{ 80 00 81 01 09 } "
#define SD_WITH(members) "A6{ " SD_HEADER members "} "
#define SD SD_WITH(INSTANCE KEYS)

#define USIM_AID_OCTETS 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x01, 0x00
#define RFM_AID "4F 09 A0 00 00 05 59 10 10 00 01 "
#define TARS_WITH(tars) "A0{ " tars "} "
#define TARS TARS_WITH("04 03 B0 01 20 ")
#define MSL "81 01 02 "
#define DOMAINS "04 01 00 04 01 00 "
#define ADF_WITH(members) "30{ " members "} "
#define ADF ADF_WITH("80 10 " PKG_USIM_AID " 81 01 00 82 01 00 ")
#define RFM_HEADER "A0{ 80 00 81 01 0A } "
#define RFM_WITH(members) "A7{ " RFM_HEADER members "} "
#define RFM RFM_WITH(RFM_AID TARS MSL DOMAINS ADF)

/* ---- what the card holds ---- */

/* 126 octets of value, for an object one octet past the Data Store's room. */
#define FILL21 "11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 "
#define FILL126 FILL21 FILL21 FILL21 FILL21 FILL21 FILL21

#define THIRD_AID "4F 08 A0 00 00 01 51 00 00 02 "
#define SSD_STATE_WITH(aid, members, lcs) SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID aid members SSD_PRIVILEGES "83 01 " lcs " " C9))
#define SSD_WITH(aid, members) SSD_STATE_WITH(aid, members, "0F")

/*
 * A domain's association and its parameters as a receiving application (urdos/sd.h): the extradite AID none (the MNO-SD), its
 * own (itself), one made before (that one); refused with invalid-parameter (TCA v3.4.1 clause 8.7.3): another, another on the
 * MNO-SD (its own is taken, UX-97), and an association to a domain that is not PERSONALIZED; the UICC Toolkit Application
 * specific parameters' MSL and TARs kept (TS 102 226 v19 clause 8.2.1.3.2.2.1), every refusal of the field.
 */
static void test_domain_parameters(void)
{
    urdos_sd sd;

    empty_card(32u);
    good(BEFORE SD SSD_WITH(SECOND_AID, "") SSD_WITH(THIRD_AID, THIRD_AID) END);
    CHECK(urdos_sd_read(&fs, 0u, &sd) && sd.associated == 0u);
    CHECK(urdos_sd_read(&fs, 1u, &sd) && sd.associated == 0u && sd.tar_count == 0u && sd.msl_len == 0u);
    CHECK(urdos_sd_read(&fs, 2u, &sd) && sd.associated == 2u);
    good(BEFORE SD SSD_WITH(SECOND_AID, SECOND_AID) SSD_WITH(THIRD_AID, SECOND_AID) END);
    CHECK(urdos_sd_read(&fs, 1u, &sd) && sd.associated == 1u);
    CHECK(urdos_sd_read(&fs, 2u, &sd) && sd.associated == 1u);
    refused(BEFORE SD SSD_WITH(SECOND_AID, THIRD_AID) END, URDOS_PE_INVALID_PARAMETER, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID THIRD_AID PRIVILEGES LCS C9) KEYS) END, URDOS_PE_INVALID_PARAMETER, SD_ELEMENT);
    refused(BEFORE SD SSD_STATE_WITH(SECOND_AID, SECOND_AID, "07") END, URDOS_PE_INVALID_PARAMETER, SD_ELEMENT);
    refused(BEFORE SD SSD_STATE_WITH(SECOND_AID, "", "07") SSD_WITH(THIRD_AID, SECOND_AID) END, URDOS_PE_INVALID_PARAMETER, SD_ELEMENT);
    refused(BEFORE SD SSD_STATE_WITH(SECOND_AID, "", "8F") SSD_WITH(THIRD_AID, SECOND_AID) END, URDOS_PE_INVALID_PARAMETER, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES "83 01 07 " C9) KEYS) SSD_WITH(SECOND_AID, "") END,
            URDOS_PE_INVALID_PARAMETER, SD_ELEMENT);
    good(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID MNO_AID PRIVILEGES LCS C9) KEYS) END); CHECK(urdos_sd_read(&fs, 0u, &sd) && sd.associated == 0u);
    good(BEFORE SD SSD_STATE_WITH(SECOND_AID, "", "07") END); /* SELECTABLE itself, associated with the MNO-SD: taken. */
    /* The toolkit field: MSL '01 12', two TARs. */
    good(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 TOOLKIT_WITH("12", "06 6C 75 65 6C 75 66"))) END);
    CHECK(urdos_sd_read(&fs, 1u, &sd) && sd.msl_len == 2u && sd.msl[0] == 0x01u && sd.msl[1] == 0x12u && sd.tar_count == 2u
          && sd.tars[1][2] == 0x66u);
    /* A TAR another domain has; a TAR length that is no multiple of 3; five TARs; an MSL Parameter other than '01'. */
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 TOOLKIT_WITH("0F", "03 6C 75 65")))
            SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID THIRD_AID SSD_PRIVILEGES C9 TOOLKIT_WITH("0F", "03 6C 75 65"))) END, URDOS_PE_BAD_VALUES, SD_ELEMENT);
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 TOOLKIT_WITH("0E", "02 6C 75"))) END, URDOS_PE_BAD_VALUES, SD_ELEMENT);
    /*
     * A TAR already assigned on the card (TS 102 226 v19 clause 8.2.1.3.2.7): the issuer domain's 'B2 01 00' (TS 101 220
     * v19 Table D.1), one given twice in the field, an RFM instance's made before the domain; and an RFM instance's
     * tarList with a domain's TAR Value.
     */
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 TOOLKIT_WITH("0F", "03 B2 01 00"))) END,
            URDOS_PE_BAD_VALUES, SD_ELEMENT);
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 TOOLKIT_WITH("12", "06 6C 75 65 6C 75 65"))) END,
            URDOS_PE_BAD_VALUES, SD_ELEMENT);
    refused(BEFORE SD RFM SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 TOOLKIT_WITH("0F", "03 B0 01 20"))) END,
            URDOS_PE_BAD_VALUES, SD_ELEMENT);
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 TOOLKIT_WITH("0F", "03 B0 01 20")))
            RFM_WITH(RFM_AID TARS MSL DOMAINS ADF) END, URDOS_PE_BAD_VALUES, RFM_ELEMENT);
    /* The same with the domain at another TAR: taken (the refusal above is the TAR's). */
    good(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 TOOLKIT_WITH("0F", "03 B0 01 21")))
         RFM_WITH(RFM_AID TARS MSL DOMAINS ADF) END);
    good(BEFORE SD RFM SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 TOOLKIT_WITH("0F", "03 B0 01 21"))) END);
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9
                                            TOOLKIT_WITH("1B", "0F 01 01 01 02 02 02 03 03 03 04 04 04 05 05 05"))) END,
            URDOS_PE_FEATURE_NOT_SUPPORTED, SD_ELEMENT);
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 "EA{ 80 0A 01 00 00 00 00 02 02 12 00 00 } ")) END,
            URDOS_PE_FEATURE_NOT_SUPPORTED, SD_ELEMENT);
    /* An MSL of Minimum SPI1 with its data missing or too long; a field that ends before its TAR field. */
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 "EA{ 80 09 01 00 00 00 00 01 01 00 00 } ")) END, URDOS_PE_BAD_VALUES, SD_ELEMENT);
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 "EA{ 80 0B 01 00 00 00 00 03 01 12 12 00 00 } ")) END, URDOS_PE_BAD_VALUES, SD_ELEMENT);
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 "EA{ 80 05 01 00 00 00 00 } ")) END, URDOS_PE_BAD_VALUES, SD_ELEMENT);
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 "EA{ 80 03 01 00 00 } ")) END, URDOS_PE_BAD_VALUES, SD_ELEMENT);
}

/* ---- a profile's domain with the AID of the ISD-A, which is the platform's ---- */

static uint8_t platform_memory[4096];

static bool platform_read(void *ctx, uint32_t at, uint8_t *into, size_t len)
{
    (void)ctx;
    if (at > sizeof(platform_memory) || len > sizeof(platform_memory) - at) {
        return false;
    }
    memcpy(into, &platform_memory[at], len);
    return true;
}

static bool platform_write(void *ctx, uint32_t at, const uint8_t *data, size_t len)
{
    (void)ctx;
    if (at > sizeof(platform_memory) || len > sizeof(platform_memory) - at) {
        return false;
    }
    memcpy(&platform_memory[at], data, len);
    return true;
}

/* A platform's file system of its own: formatted, with the MF that owns its objects (as tests/test_sd.c makes one). */
static void platform_fresh(urdos_fs *platform, const urdos_storage *backing)
{
    urdos_file_spec mf;
    urdos_node made = URDOS_NODE_NONE;

    memset(platform_memory, 0, sizeof(platform_memory));
    CHECK_EQ_U(urdos_fs_format(platform, backing, 4u, 2u, 32u), URDOS_FS_OK);
    memset(&mf, 0, sizeof(mf));
    mf.kind = URDOS_FILE_MF;
    mf.parent = URDOS_NODE_NONE;
    mf.lcs = URDOS_LCS_ACTIVATED;
    mf.arr_fid = 0x2F06u;
    mf.arr_record = 1u;
    mf.link = URDOS_NODE_NONE;
    CHECK_EQ_U(urdos_fs_create(platform, &mf, &made), URDOS_FS_OK);
}

static void test_isd_a_aid_refused(void)
{
    static const urdos_storage platform_storage = { NULL, sizeof(platform_memory), platform_read, platform_write, NULL, NULL, NULL, NULL, NULL };
    static const uint8_t second[] = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x01 };
    static const uint8_t mno[] = { MNO_AID_OCTETS };
    static urdos_fs platform;
    urdos_sd isd_a;

    platform_fresh(&platform, &platform_storage);
    memset(&isd_a, 0, sizeof(isd_a));
    isd_a.aid_len = sizeof(second);
    memcpy(isd_a.aid, second, sizeof(second));
    isd_a.privileges[0] = 0x80u;
    isd_a.privileges[1] = 0xC0u;
    isd_a.life_cycle = URDOS_SD_PERSONALIZED;
    CHECK_EQ_U(urdos_sd_create(&platform, 0u, &isd_a), URDOS_FS_OK);
    /* Without the platform: the second domain installs. */
    platform_for_run = NULL;
    good(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 TOOLKIT_NONE)) END);
    /* With it: that domain is the ISD-A's AID and refused, the profile with it (bad-values, the domain's element). */
    platform_for_run = &platform;
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9 TOOLKIT_NONE)) END, URDOS_PE_BAD_VALUES, SD_ELEMENT);
    /* The MNO-SD of the same AID as well. */
    isd_a.aid_len = sizeof(mno);
    memcpy(isd_a.aid, mno, sizeof(mno));
    platform_fresh(&platform, &platform_storage);
    CHECK_EQ_U(urdos_sd_create(&platform, 0u, &isd_a), URDOS_FS_OK);
    refused(BEFORE SD END, URDOS_PE_BAD_VALUES, SD_ELEMENT);
    platform_for_run = NULL;
}

static void test_installed(void)
{
    static const uint8_t mno[] = { MNO_AID_OCTETS };
    static const uint8_t key[] = { KEY_OCTETS };
    static const uint8_t usim[] = { USIM_AID_OCTETS };
    urdos_sd sd;
    urdos_sd_keyset set;
    urdos_rfm rfm;
    uint8_t index = 0xFFu;
    uint8_t stored[URDOS_SD_STORE_VALUE_MAX];
    size_t stored_len = 0u;
    static const uint8_t tar[3] = { 0xB0, 0x01, 0x20 };

    empty_card(32u);
    good(BEFORE SD RFM END);
    CHECK(urdos_sd_read(&fs, 0u, &sd));
    CHECK(sd.aid_len == sizeof(mno) && memcmp(sd.aid, mno, sizeof(mno)) == 0);
    CHECK(sd.privileges[0] == 0x82u && sd.privileges[1] == 0xDCu && sd.privileges[2] == 0x00u && sd.life_cycle == 0x0Fu);
    CHECK(!urdos_sd_read(&fs, 1u, &sd));
    CHECK(urdos_sd_keyset_read(&fs, 0u, 2u, &set));
    CHECK(set.keys[0].type == 0x88u && set.keys[0].len == 16u && set.keys[0].mac_len == 8u && memcmp(set.keys[0].data, key, 16u) == 0);
    CHECK(set.keys[1].type == 0x88u && set.keys[2].type == 0u);
    CHECK(set.counter[0] == 0u && set.counter[4] == 0u);
    CHECK(!urdos_sd_keyset_read(&fs, 0u, 1u, &set));
    CHECK(!urdos_sd_keyset_read(&fs, 0u, 3u, &set));
    CHECK(urdos_rfm_read(&fs, 0u, &rfm));
    CHECK(rfm.aid_len == 9u && rfm.sd == 0u && rfm.tar_count == 1u && memcmp(rfm.tars[0], tar, 3u) == 0 && rfm.msl == 0x02u);
    CHECK(rfm.uicc_access.len == 1u && rfm.uicc_access.value[0] == 0u && rfm.uicc_admin.len == 1u);
    CHECK(rfm.adf_aid_len == sizeof(usim) && memcmp(rfm.adf_aid, usim, sizeof(usim)) == 0);
    CHECK(rfm.adf_access.len == 1u && rfm.adf_admin.len == 1u);
    CHECK(urdos_rfm_by_tar(&fs, tar, &index, &rfm) && index == 0u);
    /* What the installation held of the key is gone from its record once it is over. */
    CHECK(!in_record(key, sizeof(key)));

    /*
     * lifeCycleState absent: '07'; the extradite AID taken and read over; what the instance has beside is read over, but
     * processData, whose STORE DATA (BER-TLV, P1 '90') writes the Data Store (TCA v3.4.1 clause 8.7.3).
     */
    good(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES C9
                                      "EF{ C7 02 00 10 } " TOOLKIT_NONE "30{ 04 0D 80 E2 90 00 08 42 06 01 02 03 04 05 06 } B0{ 5F 20 01 00 }")) END);
    CHECK(urdos_sd_read(&fs, 0u, &sd) && sd.life_cycle == 0x07u);
    CHECK(urdos_sd_store_get(&fs, 0u, 0x42u, stored, sizeof(stored), &stored_len) && stored_len == 6u && stored[5] == 0x06u);
    /* sdPersoData into the Data Store (clause 8.6.4), an empty DGI '0070' too; openPersoData and catTpParameters read over. */
    good(BEFORE SD_WITH(INSTANCE "A3{ 04 03 00 70 00 04 0B 00 70 08 45 06 06 05 04 03 02 01 } A4{ 04 01 00 } A5{ 02 01 10 02 01 10 }") END);
    CHECK(!urdos_sd_keyset_read(&fs, 0u, 1u, &set) && !urdos_sd_keyset_read(&fs, 0u, 2u, &set));
    CHECK(urdos_sd_store_get(&fs, 0u, 0x45u, stored, sizeof(stored), &stored_len) && stored_len == 6u && stored[0] == 0x06u);
    /* The counter, on the first key of a set or on a later one; the same one twice. */
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "85 05 00 00 00 01 02 ", COMPONENT("88", KEY_DATA, "")) AES("02"))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 2u, &set) && set.counter[3] == 1u && set.counter[4] == 2u);
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(AES("01") KEY("02", "02", "85 05 00 00 00 03 04 ", COMPONENT("88", KEY_DATA, "")))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 2u, &set) && set.counter[3] == 3u && set.counter[4] == 4u);
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "85 05 00 00 00 03 04 ", COMPONENT("88", KEY_DATA, ""))
                                              KEY("02", "02", "85 05 00 00 00 03 04 ", COMPONENT("88", KEY_DATA, "")))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 2u, &set) && set.counter[3] == 3u);
    /* macLength: 4 for an AES KID key; any for another key, in the long form too (X.690 clause 8.3). */
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("02", "02", "", COMPONENT("88", KEY_DATA, "87 01 04 ")))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 2u, &set) && set.keys[1].mac_len == 4u);
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "87 02 00 C8 ")))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 2u, &set) && set.keys[0].mac_len == 0xC8u);
    /* AES keys of 24 and 32 octets. */
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "03", "", COMPONENT("88", KEY_DATA " " KEY_DATA, ""))
                                              KEY("02", "03", "", COMPONENT("88", KEY_DATA " 01 02 03 04 05 06 07 08", "")))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 3u, &set) && set.keys[0].len == 32u && set.keys[1].len == 24u);
    /*
     * A triple DES key ('80') of two or three keys in an SCP80 set, its MAC length none (the CC is the whole
     * block); 8 or 32 octets bad-values, nothing of the set left (TCA v3.4.1 clause 8.6.3). UX-97: a bundle of
     * equal keys, a DES key at SCP03's, SCP02's or SCP81's versions or as the DAP set's key '01' is left out.
     */
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "04", "", COMPONENT("80", "01 02 03 04 05 06 07 08", "")))) END,
            URDOS_PE_BAD_VALUES, SD_ELEMENT);
    CHECK(!urdos_sd_keyset_read(&fs, 0u, 4u, &set));
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "04", "", COMPONENT("80", DES_DATA, "")))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 4u, &set) && set.keys[0].type == 0x80u && set.keys[0].len == 16u && set.keys[0].mac_len == 0u);
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("02", "04", "", COMPONENT("80", DES_DATA " 11 12 13 14 15 16 17 18", "87 01 04 ")))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 4u, &set) && set.keys[1].type == 0x80u && set.keys[1].len == 24u && set.keys[1].mac_len == 0u);
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(AES("01") KEY("02", "02", "", COMPONENT("80", DES_DATA " 01 02 03 04 05 06 07 08", "")))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 2u, &set) && set.keys[0].len == 16u && set.keys[1].len == 0u);
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "04", "", COMPONENT("80", "01 02 03 04 05 06 07 08 01 02 03 04 05 06 07 08", "")))) END);
    CHECK(!urdos_sd_keyset_read(&fs, 0u, 4u, &set));
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(AES("01") AES("02") KEY("01", "01", "", COMPONENT("80", "01 02 03 04 05 06 07 08", "")))) END,
            URDOS_PE_BAD_VALUES, SD_ELEMENT);
    CHECK(!urdos_sd_keyset_read(&fs, 0u, 1u, &set) && !urdos_sd_keyset_read(&fs, 0u, 2u, &set));
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "30", "", COMPONENT("80", DES_DATA, "")) KEY("01", "20", "", COMPONENT("82", DES_DATA, ""))
                                              KEY("02", "40", "", COMPONENT("80", DES_DATA, "")) KEY("01", "11", "", COMPONENT("80", DES_DATA, "")))) END);
    CHECK(!urdos_sd_keyset_read(&fs, 0u, 0x30u, &set) && !urdos_sd_keyset_read(&fs, 0u, 0x11u, &set));
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "20", "", COMPONENT("88", KEY_DATA, "")))) END, URDOS_PE_FEATURE_NOT_SUPPORTED, SD_ELEMENT);
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("02", "11", "", COMPONENT("80", DES_DATA, "")))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 0x11u, &set) && set.keys[1].type == 0x80u && set.keys[1].len == 16u);
    /* Key version '0F' and key identifier '03', the edges of what is taken. */
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("03", "0F", "", COMPONENT("88", KEY_DATA, "")))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 15u, &set) && set.keys[2].type == 0x88u);
}

static void test_rfm_installed(void)
{
    static const uint8_t long_aid_tar[3] = { 0x0D, 0x0E, 0x0F };
    urdos_rfm rfm;
    uint8_t index = 0u;

    empty_card(32u);
    /* No tarList: bytes 13 to 15 of an AID of 15 octets or more; a shorter one names no TAR and installs. */
    good(BEFORE SD RFM_WITH("4F 10 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 " MSL DOMAINS) END);
    CHECK(urdos_rfm_read(&fs, 0u, &rfm) && rfm.tar_count == 1u && memcmp(rfm.tars[0], long_aid_tar, 3u) == 0 && rfm.adf_aid_len == 0u);
    good(BEFORE SD RFM_WITH("4F 0F 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F " MSL DOMAINS) END);
    CHECK(urdos_rfm_read(&fs, 0u, &rfm) && rfm.tar_count == 1u && memcmp(rfm.tars[0], long_aid_tar, 3u) == 0);
    good(BEFORE SD RFM_WITH(RFM_AID MSL DOMAINS) END);
    CHECK(urdos_rfm_read(&fs, 0u, &rfm) && rfm.tar_count == 0u);
    /* securityDomainAID: the MNO-SD, or a second domain. */
    good(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES C9)) RFM_WITH(RFM_AID SECOND_AID TARS MSL DOMAINS) END);
    CHECK(urdos_rfm_read(&fs, 0u, &rfm) && rfm.sd == 1u);
    good(BEFORE SD RFM_WITH(RFM_AID MNO_AID TARS MSL DOMAINS) END);
    CHECK(urdos_rfm_read(&fs, 0u, &rfm) && rfm.sd == 0u);
    /* Four TARs; the access domains this card takes: '00', '02' with its three octets, 'FF'. */
    good(BEFORE SD RFM_WITH(RFM_AID TARS_WITH("04 03 B0 01 20 04 03 B0 01 21 04 03 B0 01 22 04 03 B0 01 23 ") MSL
                            "04 04 02 01 02 03 04 01 FF " ADF_WITH("80 10 " PKG_USIM_AID " 81 01 FF 82 04 02 00 00 80 ")) END);
    CHECK(urdos_rfm_read(&fs, 0u, &rfm) && rfm.tar_count == 4u && rfm.uicc_access.len == 4u && rfm.uicc_admin.value[0] == 0xFFu);
    CHECK(rfm.adf_access.value[0] == 0xFFu && rfm.adf_admin.len == 4u && rfm.adf_admin.value[3] == 0x80u);
    /* One list naming a TAR twice still names one instance: taken as it stands, as the workstation path takes it. */
    good(BEFORE SD RFM_WITH(RFM_AID TARS_WITH("04 03 B0 01 20 04 03 B0 01 20 ") MSL DOMAINS) END);
    CHECK(urdos_rfm_read(&fs, 0u, &rfm) && rfm.tar_count == 2u && urdos_rfm_by_tar(&fs, rfm.tars[1], &index, &rfm) && index == 0u);
    /* Two instances, by their TARs. */
    good(BEFORE SD RFM RFM_WITH("4F 09 A0 00 00 05 59 10 10 00 02 " TARS_WITH("04 03 B0 01 40 ") MSL DOMAINS) END);
    {
        static const uint8_t second[3] = { 0xB0, 0x01, 0x40 };

        CHECK(urdos_rfm_by_tar(&fs, second, &index, &rfm) && index == 1u && rfm.aid[8] == 0x02u);
    }
}

/* ---- what the card refuses, by status ---- */

#define FORMAT URDOS_PE_INVALID_REQUEST_FORMAT
#define PARAMETER URDOS_PE_INVALID_PARAMETER
#define VALUES URDOS_PE_BAD_VALUES
#define FEATURE URDOS_PE_FEATURE_NOT_SUPPORTED
#define MEMORY URDOS_PE_NOT_ENOUGH_MEMORY

static void test_sd_refused(void)
{
    urdos_sd_keyset set;

    empty_card(32u);
    /* The element's members: unknown, in another form, out of order, twice, missing. */
    refused(BEFORE SD_WITH(INSTANCE "A7{ 04 01 00 }") END, PARAMETER, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE "04 01 00 ") END, PARAMETER, SD_ELEMENT);
    refused(BEFORE SD_WITH("81 01 00 ") END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(KEYS INSTANCE) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE INSTANCE) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE "A3{ 04 03 00 70 00 } " KEYS) END, FORMAT, SD_ELEMENT);
    /*
     * The Data Store's refusals as the installation's status: a DGI other than '0070' (feature-not-supported), a DGI that
     * does not read, an object the domain makes itself ('C1', GPCS v2.4 clause 11.11.2.3: "shall be rejected"),
     * changing the AID ('4F', not built); processData that is no STORE DATA, or encrypted (P1 'F0': b7-b6 '11'), or application
     * dependent (P1 '80'), or whose Lc is not its data field.
     */
    refused(BEFORE SD_WITH(INSTANCE "A3{ 04 05 00 71 02 42 00 } ") END, URDOS_PE_FEATURE_NOT_SUPPORTED, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE "A3{ 04 03 00 70 05 } ") END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE "A3{ 04 02 00 70 } ") END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE "A3{ 04 00 } ") END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE "A3{ 04 06 00 70 03 C1 01 00 } ") END, VALUES, SD_ELEMENT);
    /* A98: '4F' changes the MNO-SD's AID (CIC v2.1 page 77), of 5 to 16 octets: one of 1 is a bad value. */
    refused(BEFORE SD_WITH(INSTANCE "A3{ 04 06 00 70 03 4F 01 00 } ") END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES C9 "30{ 04 07 80 CA 00 42 02 42 00 }")) END,
            URDOS_PE_FEATURE_NOT_SUPPORTED, SD_ELEMENT);
    /* A29: processData is the domain's own STORE DATA; ciphered ("encryption shall not be used") or of no format, a bad value. */
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES C9 "30{ 04 07 80 E2 F0 00 02 42 00 }")) END, VALUES,
            SD_ELEMENT);
    /*
     * Ciphered in the DGI format too, P1 'A8' (last block, b7-b6 '01' "by DGI", b5-b4 '01' DGIs), whose '0070' is
     * no ciphered DGI: the package's values are in clear (sd_perso.c, t->call NULL). 'F0' above meets the TLV
     * format's own refusal first, so a fault planted in this check shows only here.
     */
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES C9 "30{ 04 0A 80 E2 A8 00 05 00 70 02 42 00 }")) END,
            VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES C9 "30{ 04 07 80 E2 80 00 02 42 00 }")) END, VALUES,
            SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES C9 "30{ 04 07 80 E2 90 00 03 42 00 }")) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES C9 "30{ 04 04 80 E2 90 00 }")) END, VALUES, SD_ELEMENT);
    /*
     * A109: more than the MNO-SD's store holds, 256 octets: two objects of
     * 126 (256 with their tags and lengths) fit, a third of none does not.
     */
    good(BEFORE SD_WITH(INSTANCE "A3{ 04 81 83 00 70 80 42 7E " FILL126 " } ") END);
    refused(BEFORE SD_WITH(INSTANCE "A3{ 04 82 01 07 00 70 FF 01 03 42 7E " FILL126 " 45 7E " FILL126 " 5F 20 00 } ") END,
            URDOS_PE_NOT_ENOUGH_MEMORY, SD_ELEMENT);
    /* '00CF' and '7F0D' (A98, N10): the diversification data kept; a Default Key Set the domain does not hold, a bad value. */
    good(BEFORE SD_WITH(INSTANCE "A3{ 04 0D 00 CF 0A 01 02 03 04 05 06 07 08 09 0A } ") END);
    {
        uint8_t kept[URDOS_SD_STORE_VALUE_MAX];
        size_t kept_len = 0u;

        CHECK(urdos_sd_store_get(&fs, 0u, 0x00CFu, kept, sizeof(kept), &kept_len) && kept_len == 10u && kept[9] == 0x0Au);
    }
    refused(BEFORE SD_WITH(INSTANCE "A3{ 04 04 7F 0D 01 30 } ") END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH("") END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH("A3{ 04 01 00 }") END, FORMAT, SD_ELEMENT);
    /* The instance: its mandatory members, their sizes, their order, a tag it has no member of. */
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES)) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID C9)) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID MNO_AID PRIVILEGES C9)) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID SECOND_AID SECOND_AID SSD_PRIVILEGES C9)) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID "4F 04 A0 00 00 01 " PRIVILEGES C9)) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(PRIVILEGES LOAD_AID CLASS_AID MNO_AID C9)) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID C9 PRIVILEGES)) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES C9 TOOLKIT_NONE "EF{ C7 02 00 10 }")) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID "A2{ 04 01 00 } " C9)) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES "C9{} 84 01 00 ")) END, PARAMETER, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH("4F 04 A0 00 00 01 " CLASS_AID MNO_AID PRIVILEGES C9)) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID "4F 11 A0 00 00 01 51 00 00 00 00 00 00 00 00 00 00 00 00 " PRIVILEGES C9)) END,
            VALUES, SD_ELEMENT);
    /*
     * Privileges of two octets, and of four, are no coding of GPCS v2.4 Table 11-43 ('01' or '03', page 191); one octet is
     * extended by Table 6-2 (urdos_privileges_extend), which privilege.c's own test holds row by row.
     */
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID "82 02 82 DC " C9)) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID "82 04 82 DC 00 00 " C9)) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES "83 02 07 07 " C9)) END, VALUES, SD_ELEMENT);
    /* Two domains of one AID. */
    refused(BEFORE SD SD END, VALUES, SD_ELEMENT);
    /* keyList: empty, an entry that is no SEQUENCE. */
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH("")) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH("04 01 00 ")) END, FORMAT, SD_ELEMENT);
    /* A key: its mandatory members, order, tags, forms and sizes. */
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY_WITH("82 01 01 83 01 02 30{ " COMPONENT("88", KEY_DATA, "") "} "))) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY_WITH("95 01 18 83 01 02 30{ " COMPONENT("88", KEY_DATA, "") "} "))) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY_WITH("95 01 18 82 01 01 30{ " COMPONENT("88", KEY_DATA, "") "} "))) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY_WITH("95 01 18 82 01 01 83 01 02 "))) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", ""))) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY_WITH("82 01 01 95 01 18 83 01 02 30{ " COMPONENT("88", KEY_DATA, "") "} "))) END, FORMAT,
            SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY_WITH("95 01 18 84 01 00 82 01 01 83 01 02 30{ " COMPONENT("88", KEY_DATA, "") "} "))) END,
            PARAMETER, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY_WITH("B5{ 04 01 18 } 82 01 01 83 01 02 30{ " COMPONENT("88", KEY_DATA, "") "} "))) END,
            FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY_WITH("95 03 18 00 00 82 01 01 83 01 02 30{ " COMPONENT("88", KEY_DATA, "") "} "))) END,
            VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY_WITH("95 01 18 96 02 00 00 82 01 01 83 01 02 30{ " COMPONENT("88", KEY_DATA, "") "} "))) END,
            VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY_WITH("95 01 18 82 02 01 01 83 01 02 30{ " COMPONENT("88", KEY_DATA, "") "} "))) END,
            VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY_WITH("95 01 18 82 01 01 83 00 30{ " COMPONENT("88", KEY_DATA, "") "} "))) END, VALUES,
            SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "85 04 00 00 00 01 ", COMPONENT("88", KEY_DATA, "")))) END, VALUES, SD_ELEMENT);
    /* Its component: one, a SEQUENCE, with a type and its data, of the tags it has, in their order. */
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", "04 01 00 "))) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "") COMPONENT("88", KEY_DATA, "")))) END, FEATURE,
            SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", "30{ 86{ " KEY_DATA " } } "))) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", "30{ 80 01 88 } "))) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", "30{ 86{ " KEY_DATA " } 80 01 88 } "))) END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "81 01 00 ")))) END, PARAMETER, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", "30{ 80 00 86{ " KEY_DATA " } } "))) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", "30{ 80 02 FF 88 86{ " KEY_DATA " } } "))) END, FEATURE, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", "", "")))) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA " " KEY_DATA " 00", "")))) END, FEATURE, SD_ELEMENT);
    /* macLength: an INTEGER of 0 to 255 in its shortest form. */
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "87 01 80 ")))) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "87 02 00 7F ")))) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "87 02 01 00 ")))) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "87 00 ")))) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "87 03 00 00 08 ")))) END, VALUES, SD_ELEMENT);
    /* What the card does not take: key versions and identifiers out of SCP80's, a type of Table 11-16 it refuses. */
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "00", "", COMPONENT("88", KEY_DATA, "")))) END, FEATURE, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "10", "", COMPONENT("88", KEY_DATA, "")))) END, FEATURE, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("00", "02", "", COMPONENT("88", KEY_DATA, "")))) END, FEATURE, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("04", "02", "", COMPONENT("88", KEY_DATA, "")))) END, FEATURE, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("85", KEY_DATA, "")))) END, FEATURE, SD_ELEMENT);
    /* A PSK TLS key at SCP81's '40' is a key record (urdos_sd_key_check); at '70' it is none ('6A80', bad-values). */
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "40", "", COMPONENT("85", KEY_DATA, "")))) END);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "70", "", COMPONENT("85", KEY_DATA, "")))) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("89", KEY_DATA, "")))) END, FEATURE, SD_ELEMENT);
    /* Key lengths and checksum lengths out of range. */
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", "01 02 03 04 05 06 07 08", "")))) END, VALUES, SD_ELEMENT);
    /* A DES key of 32 octets: its type is taken, its length not (triple DES has 16 or 24). */
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("80", KEY_DATA " " KEY_DATA, "")))) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("02", "02", "", COMPONENT("88", KEY_DATA, "87 01 06 ")))) END, VALUES, SD_ELEMENT);
    /*
     * TS 102 225 v19 reader: the KID's MAC of an SCP80 set (and of the DAP set '11') is 4 or 8 octets alone
     * (TS 102 225 v19 clause 5.1.3.1): every other macLength a bad value (TCA v3.4.1 clause 8.11); a KIc's
     * is ignored (TCA v3.4.1 clause 8.6.3: "This value shall be ignored by the eUICC for other key types").
     */
    {
#define KID_MAC(mac) BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("02", "02", "", COMPONENT("88", KEY_DATA, mac)))) END
        static const char *const lengths[] = { KID_MAC("87 01 00 "), KID_MAC("87 01 01 "), KID_MAC("87 01 03 "), KID_MAC("87 01 05 "),
                                               KID_MAC("87 01 07 "), KID_MAC("87 01 09 "), KID_MAC("87 01 10 "), KID_MAC("87 01 7F "),
                                               KID_MAC("87 02 00 80 "), KID_MAC("87 02 00 FF ") };
#undef KID_MAC
        size_t i;

        for (i = 0u; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
            refused(lengths[i], VALUES, SD_ELEMENT);
        }
        good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("02", "11", "", COMPONENT("88", KEY_DATA, "87 01 08 ")))) END);
        refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("02", "11", "", COMPONENT("88", KEY_DATA, "87 01 02 ")))) END, VALUES, SD_ELEMENT);
        good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "87 01 02 ")))) END);
    }
    /* Twice the same key; two counters for one set. */
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(AES("01") AES("01"))) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "85 05 00 00 00 00 01 ", COMPONENT("88", KEY_DATA, ""))
                                                 KEY("02", "02", "85 05 00 00 00 00 02 ", COMPONENT("88", KEY_DATA, "")))) END,
            VALUES, SD_ELEMENT);
    /*
     * The same for an SCP03 set and the DAP set: their versions ('31', '11') are bits 49 and 17 of the record of the
     * counters given, past the 16 bits it had; the second counter went unseen.
     */
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "31", "85 05 00 00 00 00 01 ", COMPONENT("88", KEY_DATA, ""))
                                                 KEY("02", "31", "85 05 00 00 00 00 02 ", COMPONENT("88", KEY_DATA, "")))) END,
            VALUES, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "11", "85 05 00 00 00 00 01 ", COMPONENT("88", KEY_DATA, ""))
                                                 KEY("02", "11", "85 05 00 00 00 00 02 ", COMPONENT("88", KEY_DATA, "")))) END,
            VALUES, SD_ELEMENT);
    /* The DAP set itself: TCA v3.4 test case 8.2.6.15's MNO-SD carries key '02' of version '11' beside the set '01'. */
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(AES("01") AES("02") KEY("02", "11", "", COMPONENT("88", KEY_DATA, "")))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 0x11u, &set) && set.keys[1].len == 16u && set.keys[0].type == 0u);
}

static void test_rfm_refused(void)
{
    empty_card(32u);
    /* Before any security domain. */
    refused(BEFORE RFM END, FORMAT, RFM_ELEMENT);
    /* Its mandatory members. */
    refused(BEFORE SD RFM_WITH(TARS MSL DOMAINS) END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS DOMAINS) END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL "04 01 00 ") END, FORMAT, RFM_ELEMENT);
    /* Unknown tags, forms, order, a member too often. */
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS "82 01 00 ") END, PARAMETER, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS "A3{ 04 01 00 }") END, PARAMETER, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID MNO_AID MNO_AID MSL DOMAINS) END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS "04 01 00 ") END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID MSL TARS DOMAINS) END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS "A1{ 04 01 02 } " DOMAINS) END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID "80 03 B0 01 20 " MSL DOMAINS) END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS ADF ADF) END, FORMAT, RFM_ELEMENT);
    /* Sizes. */
    refused(BEFORE SD RFM_WITH("4F 04 A0 00 00 05 " TARS MSL DOMAINS) END, VALUES, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID "4F 04 A0 00 00 01 " TARS MSL DOMAINS) END, VALUES, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS "81 02 02 00 " DOMAINS) END, VALUES, RFM_ELEMENT);
    /* tarList: empty, a TAR of other than 3 octets, an entry that is no OCTET STRING or is constructed, more than four. */
    refused(BEFORE SD RFM_WITH(RFM_AID TARS_WITH("") MSL DOMAINS) END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS_WITH("04 02 B0 01 ") MSL DOMAINS) END, VALUES, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS_WITH("80 03 B0 01 20 ") MSL DOMAINS) END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS_WITH("24{ 04 03 B0 01 20 }") MSL DOMAINS) END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS_WITH("04 03 B0 01 20 04 03 B0 01 21 04 03 B0 01 22 04 03 B0 01 23 04 03 B0 01 24 ") MSL DOMAINS) END,
            MEMORY, RFM_ELEMENT);
    /* Access domains: the parameters it does not take, and data of another length than their parameter's. */
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL "04 01 01 04 01 00 ") END, FEATURE, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL "04 01 00 04 01 03 ") END, FEATURE, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL "04 01 7F 04 01 00 ") END, FEATURE, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL "04 01 80 04 01 00 ") END, FEATURE, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL "04 01 FE 04 01 00 ") END, FEATURE, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL "04 03 02 00 00 04 01 00 ") END, VALUES, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL "04 02 00 00 04 01 00 ") END, VALUES, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL "04 02 FF 00 04 01 00 ") END, VALUES, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL "04 00 04 01 00 ") END, VALUES, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL "04 05 02 00 00 00 00 04 01 00 ") END, VALUES, RFM_ELEMENT);
    /* adfRFMAccess: whole, of its tags, an ADF the profile has, its domains. */
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS ADF_WITH("80 10 " PKG_USIM_AID " 81 01 00 ")) END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS ADF_WITH("81 01 00 82 01 00 ")) END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS ADF_WITH("80 10 " PKG_USIM_AID " 81 01 00 82 01 00 83 01 00 ")) END, PARAMETER,
            RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS ADF_WITH("81 01 00 80 10 " PKG_USIM_AID " 82 01 00 ")) END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS ADF_WITH("A0{ 04 01 00 } 81 01 00 82 01 00 ")) END, FORMAT, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS ADF_WITH("80 04 A0 00 00 00 81 01 00 82 01 00 ")) END, VALUES, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS ADF_WITH("80 10 A0 00 00 00 87 10 02 FF FF FF FF 89 00 00 09 00 81 01 00 82 01 00 ")) END,
            VALUES, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS ADF_WITH("80 0F A0 00 00 00 87 10 02 FF FF FF FF 89 00 00 01 81 01 00 82 01 00 ")) END,
            VALUES, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS ADF_WITH("80 10 " PKG_USIM_AID " 81 01 01 82 01 00 ")) END, FEATURE, RFM_ELEMENT);
    refused(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS ADF_WITH("80 10 " PKG_USIM_AID " 81 01 00 82 02 00 00 ")) END, VALUES, RFM_ELEMENT);
    /* A security domain it names that is not there; a TAR another instance has. */
    refused(BEFORE SD RFM_WITH(RFM_AID SECOND_AID TARS MSL DOMAINS) END, VALUES, RFM_ELEMENT);
    refused(BEFORE SD RFM RFM_WITH("4F 09 A0 00 00 05 59 10 10 00 02 " TARS MSL DOMAINS) END, VALUES, RFM_ELEMENT);
    refused(BEFORE SD RFM RFM_WITH("4F 0F 01 02 03 04 05 06 07 08 09 0A 0B 0C B0 01 20 " MSL DOMAINS) END, VALUES, RFM_ELEMENT);
}

/* An element of the table of clause 8.11 that is not mandated, and a security domain: skipped with a warning, or the end. */
#define RFM_NOT_MANDATED(members) "A7{ A0{ 81 01 0A } " members "} "
#define SD_NOT_MANDATED(members) "A6{ A0{ 81 01 09 } " members "} "

static void test_not_mandated(void)
{
    static const uint8_t second[3] = { 0xB0, 0x01, 0x40 };
    urdos_rfm rfm;
    uint8_t index = 0xFFu;

    empty_card(32u);
    /* PE-RFM with an access domain the card does not take: a warning that names the element, no instance, the package goes on. */
    good(BEFORE SD RFM_NOT_MANDATED(RFM_AID TARS MSL "04 01 01 04 01 00 ") END);
    CHECK_EQ_U(report.count, 2);
    CHECK_EQ_U(report.status[0].status, FEATURE);
    CHECK(report.status[0].identified && report.status[0].with_offset);
    CHECK_EQ_U(report.status[0].identification, RFM_ELEMENT);
    CHECK_EQ_U(report.status[1].status, URDOS_PE_OK);
    CHECK(!urdos_rfm_read(&fs, 0u, &rfm));
    /* The admin domain, and either of an ADF's; what comes after the part it lacks is passed over, whatever it is. */
    good(BEFORE SD RFM_NOT_MANDATED(RFM_AID TARS MSL "04 01 00 04 01 03 A1{ 04 01 02 } " "9F7F 01 00 ") END);
    CHECK_EQ_U(report.status[0].status, FEATURE);
    CHECK(!urdos_rfm_read(&fs, 0u, &rfm));
    good(BEFORE SD RFM_NOT_MANDATED(RFM_AID TARS MSL DOMAINS ADF_WITH("80 10 " PKG_USIM_AID " 81 01 01 82 01 00 ")) END);
    CHECK_EQ_U(report.status[0].status, FEATURE);
    good(BEFORE SD RFM_NOT_MANDATED(RFM_AID TARS MSL DOMAINS ADF_WITH("80 10 " PKG_USIM_AID " 81 01 00 82 01 01 ")) END);
    CHECK_EQ_U(report.status[0].status, FEATURE);
    CHECK(!urdos_rfm_read(&fs, 0u, &rfm));
    /* Another instance of the package, after the one that is skipped, is the first the card has. */
    good(BEFORE SD RFM_NOT_MANDATED(RFM_AID TARS MSL "04 01 01 04 01 00 ")
         RFM_WITH("4F 09 A0 00 00 05 59 10 10 00 02 " TARS_WITH("04 03 B0 01 40 ") MSL DOMAINS) END);
    CHECK_EQ_U(report.count, 2);
    CHECK(urdos_rfm_read(&fs, 0u, &rfm) && !urdos_rfm_read(&fs, 1u, &rfm));
    CHECK(urdos_rfm_by_tar(&fs, second, &index, &rfm) && index == 0u);
    /* Its value out of range is no feature: the installation ends, mandated or not (clause 8.11, C2: the card's choice). */
    refused(BEFORE SD RFM_NOT_MANDATED(RFM_AID TARS MSL "04 02 00 00 04 01 00 ") END, VALUES, RFM_ELEMENT);
    /* A security domain whose key the card does not take: "shall be aborted" (clause 8.6.3), mandated or not. */
    refused(BEFORE SD_NOT_MANDATED(INSTANCE KEYS_WITH(KEY("01", "10", "", COMPONENT("88", KEY_DATA, "")))) END, FEATURE, SD_ELEMENT);
    refused(BEFORE SD_NOT_MANDATED(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "") COMPONENT("88", KEY_DATA, "")))) END,
            FEATURE, SD_ELEMENT);
    /* Not mandated and within what the card takes: installed as one that is. */
    good(BEFORE SD_NOT_MANDATED(INSTANCE KEYS) RFM_NOT_MANDATED(RFM_AID TARS MSL DOMAINS ADF) END);
    CHECK_EQ_U(report.count, 1);
    CHECK(urdos_rfm_read(&fs, 0u, &rfm));
}

/* ---- the privileges a domain is installed with, and the AIDs no domain of a profile has ---- */

#define PRIV(hex) "82 03 " hex " "
#define MNO_WITH_PRIVILEGES(privileges) SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID privileges LCS C9))
#define SSD_PRIV(aid, privileges) SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID aid privileges LCS C9))
#define SSD_PRIV_NOT_MANDATED(aid, privileges) SD_NOT_MANDATED(INSTANCE_WITH(LOAD_AID CLASS_AID aid privileges LCS C9))

static void privileges_are(uint8_t index, uint8_t b1, uint8_t b2, uint8_t b3)
{
    urdos_sd sd;

    CHECK(urdos_sd_read(&fs, index, &sd));
    CHECK_EQ_U(sd.privileges[0], b1);
    CHECK_EQ_U(sd.privileges[1], b2);
    CHECK_EQ_U(sd.privileges[2], b3);
}

/*
 * What urdos_privileges_check finds, as the installer answers it: bad-values for a coding or an
 * assignment that does not hold, the installation aborted; feature-not-supported for a privilege the card lacks, aborted
 * when the element is mandated, else a warning and the privilege not stored (TCA v3.4.1 clause 8.11, pages 67 and 68);
 * one octet extended (GPCS v2.4 clause 11.5.2.3.2 and Table 6-2); the privileges unique within a profile (SGP.02 v4.2
 * Annex C); the AIDs of SGP.02 v4.2 Annex H.
 */
static void test_privileges_installed(void)
{
    empty_card(32u);
    /* The TCA v3.4.1 MNO-SD examples (pages 132 and 133) and its SSD (page 137): stored as given. */
    good(BEFORE MNO_WITH_PRIVILEGES(PRIV("82 DC 00")) SSD_PRIV(SECOND_AID, PRIV("80 80 00")) END);
    privileges_are(0u, 0x82u, 0xDCu, 0x00u);
    privileges_are(1u, 0x80u, 0x80u, 0x00u);
    /* An SSD with Authorized Management, PERSONALIZED below the MNO-SD's, is refused (test_am_hierarchy); SELECTABLE it is stored. */
    good(BEFORE MNO_WITH_PRIVILEGES(PRIV("82 FC 80")) SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID PRIV("80 C0 00") "83 01 07 " C9)) END);
    privileges_are(0u, 0x82u, 0xFCu, 0x80u);
    privileges_are(1u, 0x80u, 0xC0u, 0x00u);
    /* One octet: the Issuer Security Domain's defaults for the MNO-SD less Final Application, a supplementary domain's for the other. */
    good(BEFORE MNO_WITH_PRIVILEGES("82 01 82 ") SSD_PRIV(SECOND_AID, "82 01 80 ") END);
    privileges_are(0u, 0x82u, 0xFCu, 0x80u);
    privileges_are(1u, 0x80u, 0x80u, 0x00u);
    /* SGP.02 v4.2 Annex C, "SHALL NOT be assigned": Card Lock, Card Terminate, Final Application, on either kind. */
    refused(BEFORE MNO_WITH_PRIVILEGES(PRIV("92 DC 00")) END, VALUES, SD_ELEMENT);
    refused(BEFORE MNO_WITH_PRIVILEGES(PRIV("8A DC 00")) END, VALUES, SD_ELEMENT);
    refused(BEFORE MNO_WITH_PRIVILEGES(PRIV("82 DE 00")) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("90 80 00")) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("80 82 00")) END, VALUES, SD_ELEMENT);
    /* The coding: an RFU bit; no Security Domain; no Trusted Path; Mandated DAP Verification without DAP Verification. */
    refused(BEFORE MNO_WITH_PRIVILEGES(PRIV("82 DC 01")) END, VALUES, SD_ELEMENT);
    refused(BEFORE MNO_WITH_PRIVILEGES(PRIV("02 DC 00")) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("80 00 00")) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("81 80 00")) END, VALUES, SD_ELEMENT);
    /* Token Verification and Receipt Generation without Authorized Management (UICC Configuration v2.0 clause 3.1.1). */
    refused(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("80 A0 00")) END, VALUES, SD_ELEMENT);
    refused(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("80 80 80")) END, VALUES, SD_ELEMENT);
    /* Delegated Management: with Authorized Management (GPCS v2.4 clause 6.6.2), and on the MNO-SD (Table 3-2's black cell). */
    refused(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("A0 C0 00")) END, VALUES, SD_ELEMENT);
    refused(BEFORE MNO_WITH_PRIVILEGES(PRIV("A2 9C 00")) END, VALUES, SD_ELEMENT);
    /*
     * Delegated Management is supported; a profile that uses it needs Token Verification and Receipt
     * Generation on its MNO-SD (SGP.02 v4.3 Table 233 "***"), which SD's '82 DC 00' has not: bad-values.
     */
    refused(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("A0 80 00")) END, VALUES, SD_ELEMENT);
    /* Not supported: mandated, the installation aborted; not mandated, a warning and the privilege left out. */
    refused(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("80 80 20")) END, FEATURE, SD_ELEMENT);
    good(BEFORE SD SSD_PRIV_NOT_MANDATED(SECOND_AID, PRIV("80 80 3C")) END);
    CHECK_EQ_U(report.count, 2);
    CHECK_EQ_U(report.status[0].status, FEATURE);
    CHECK_EQ_U(report.status[0].identification, SD_ELEMENT);
    CHECK_EQ_U(report.status[1].status, URDOS_PE_OK);
    /* Self-Removal ('04' of byte 3) is built (DELETE P2 '20') and stays granted. */
    privileges_are(1u, 0x80u, 0x80u, 0x04u);
    /* Within what the card takes, not mandated: no warning. */
    good(BEFORE SD SSD_PRIV_NOT_MANDATED(SECOND_AID, PRIV("80 80 00")) END);
    CHECK_EQ_U(report.count, 1);
    /* Unique within a profile: CVM Management (the MNO-SD has it), Card Reset, Mandated DAP Verification. */
    refused(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("82 80 00")) END, VALUES, SD_ELEMENT);
    good(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("84 80 00")) END);
    refused(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("84 80 00")) SSD_PRIV(THIRD_AID, PRIV("84 80 00")) END, VALUES, SD_ELEMENT);
    good(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("C1 80 00")) END);
    refused(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("C1 80 00")) SSD_PRIV(THIRD_AID, PRIV("C1 80 00")) END, VALUES, SD_ELEMENT);
    /* The ones that wait for G5 are stored as granted: Global Delete, Global Service, Ciphered Load File Data Block. */
    good(BEFORE SD SSD_PRIV(SECOND_AID, PRIV("80 91 40")) END);
    privileges_are(1u, 0x80u, 0x91u, 0x40u);
}

/* SGP.02 v4.2 Annex H: the ISD-R's, the ECASD's and an ISD-P's AIDs are no profile's; its neighbours are. */
static void test_platform_aids_refused(void)
{
    static const char *const refused_aids[] = {
        "4F 10 A0 00 00 05 59 10 10 FF FF FF FF 89 00 00 01 00 ", /* the ISD-R */
        "4F 10 A0 00 00 05 59 10 10 FF FF FF FF 89 00 00 02 00 ", /* the ECASD */
        "4F 10 A0 00 00 05 59 10 10 FF FF FF FF 89 00 00 0D 00 ", /* the ISD-P's load file */
        "4F 10 A0 00 00 05 59 10 10 FF FF FF FF 89 00 00 0E 00 ", /* its module */
        "4F 10 A0 00 00 05 59 10 10 FF FF FF FF 89 00 00 0F 00 ", /* the reserved ISD-P */
        "4F 10 A0 00 00 05 59 10 10 FF FF FF FF 89 00 00 10 00 ", /* the first ISD-P */
        "4F 10 A0 00 00 05 59 10 10 FF FF FF FF 89 00 FF FF 00 ", /* the last */
    };
    static const char *const taken_aids[] = {
        "4F 10 A0 00 00 05 59 10 10 FF FF FF FF 89 00 00 03 00 ", /* a code Annex H does not give */
        "4F 10 A0 00 00 05 59 10 10 FF FF FF FF 89 00 00 0C 00 ",
        "4F 10 A0 00 00 05 59 10 10 FF FF FF FF 89 01 00 00 00 ", /* past '00 FF FF' */
        "4F 10 A0 00 00 05 59 10 10 FF FF FF FF 89 00 00 01 01 ", /* the ISD-R's with another last octet */
        "4F 0F A0 00 00 05 59 10 10 FF FF FF FF 89 00 00 01 ",    /* fifteen octets */
        "4F 10 A0 00 00 05 59 10 10 01 02 73 64 56 61 6C 75 65 ", /* the TCA v3.4.1 SSD's (page 137) */
    };
    static char text_of[8192];
    size_t i;

    empty_card(32u);
    for (i = 0u; i < sizeof(refused_aids) / sizeof(refused_aids[0]); i++) {
        (void)snprintf(text_of, sizeof(text_of), BEFORE SD "A6{ " SD_HEADER "A1{ " LOAD_AID CLASS_AID "%s" SSD_PRIVILEGES LCS C9 "} } " END,
                       refused_aids[i]);
        refused(text_of, VALUES, SD_ELEMENT);
        /* As the MNO-SD too. */
        (void)snprintf(text_of, sizeof(text_of), BEFORE "A6{ " SD_HEADER "A1{ " LOAD_AID CLASS_AID "%s" PRIVILEGES LCS C9 "} } " END,
                       refused_aids[i]);
        refused(text_of, VALUES, SD_ELEMENT);
    }
    for (i = 0u; i < sizeof(taken_aids) / sizeof(taken_aids[0]); i++) {
        (void)snprintf(text_of, sizeof(text_of), BEFORE SD "A6{ " SD_HEADER "A1{ " LOAD_AID CLASS_AID "%s" SSD_PRIVILEGES LCS C9 "} } " END,
                       taken_aids[i]);
        good(text_of);
    }
    CHECK(!urdos_domain_aid_reserved(NULL, 16u));
    CHECK(!urdos_domain_aid_reserved((const uint8_t *)"", 0u));
}

/* ---- values of more than 255 octets come in pieces ---- */

static char text[65536];

/* The text with "LONG" replaced by a primitive value of `tag` and 300 octets. */
static const char *with_long(const char *pattern, const char *tag)
{
    const char *at = strstr(pattern, "LONG");
    size_t n = (size_t)(at - pattern);
    size_t i;
    char *out = text;

    memcpy(out, pattern, n);
    out += n;
    out += sprintf(out, "%s 82 01 2C ", tag);
    for (i = 0u; i < 300u; i++) {
        out += sprintf(out, "%02X ", (unsigned)(i & 0xFFu));
    }
    strcpy(out, at + 4);
    return text;
}

static void test_pieces(void)
{
    empty_card(32u);
    /* A long value read over: the install parameters. */
    good(with_long(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES "LONG")) END, "C9"));
    /* Long values that are stored are longer than any they may be. */
    refused(with_long(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID "LONG" PRIVILEGES C9)) END, "4F"), VALUES, SD_ELEMENT);
    refused(with_long(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID "LONG" C9)) END, "82"), VALUES, SD_ELEMENT);
    refused(with_long(BEFORE SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID MNO_AID PRIVILEGES "LONG" C9)) END, "83"), VALUES, SD_ELEMENT);
    refused(with_long(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY_WITH("LONG 82 01 01 83 01 02 30{ " COMPONENT("88", KEY_DATA, "") "} "))) END, "95"),
            VALUES, SD_ELEMENT);
    refused(with_long(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "LONG", COMPONENT("88", KEY_DATA, "")))) END, "85"), VALUES, SD_ELEMENT);
    refused(with_long(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", "30{ 80 01 88 LONG } "))) END, "86"), FEATURE, SD_ELEMENT);
    refused(with_long(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", "30{ LONG 86{ " KEY_DATA " } } "))) END, "80"), FEATURE, SD_ELEMENT);
    refused(with_long(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "LONG")))) END, "87"), VALUES, SD_ELEMENT);
    refused(with_long(BEFORE SD RFM_WITH("LONG" TARS MSL DOMAINS) END, "4F"), VALUES, RFM_ELEMENT);
    refused(with_long(BEFORE SD RFM_WITH(RFM_AID TARS_WITH("LONG") MSL DOMAINS) END, "04"), VALUES, RFM_ELEMENT);
    refused(with_long(BEFORE SD RFM_WITH(RFM_AID TARS "LONG" DOMAINS) END, "81"), VALUES, RFM_ELEMENT);
    refused(with_long(BEFORE SD RFM_WITH(RFM_AID TARS MSL "LONG 04 01 00 ") END, "04"), VALUES, RFM_ELEMENT);
    refused(with_long(BEFORE SD RFM_WITH(RFM_AID TARS MSL DOMAINS ADF_WITH("LONG 81 01 00 82 01 00 ")) END, "80"), VALUES, RFM_ELEMENT);
}

/* ---- the store's limits, and a store that fails ---- */

static void test_limits(void)
{
    static char many[16384];
    char *out;
    unsigned i;

    /* Sixteen security domains, and a seventeenth. */
    for (unsigned count = 16u; count <= 17u; count++) {
        empty_card(64u);
        out = many;
        out += sprintf(out, "%s", BEFORE);
        for (i = 0u; i < count; i++) {
            /* PERSONALIZED, the state a domain is associated with (TCA v3.4.1 clause 8.7.3). */
            out += sprintf(out, "A6{ A0{ 81 01 09 } A1{ %s%s4F 08 A0 00 00 01 51 00 00 %02X %s%s%s} } ", LOAD_AID, CLASS_AID, i,
                           (i == 0u) ? PRIVILEGES : SSD_PRIVILEGES, LCS, C9);
        }
        sprintf(out, "%s", END);
        if (count == 16u) {
            good(many);
        } else {
            refused(many, MEMORY, SD_ELEMENT);
        }
    }
    /* Sixteen RFM instances, and a seventeenth. */
    for (unsigned count = 16u; count <= 17u; count++) {
        empty_card(64u);
        out = many;
        out += sprintf(out, "%s%s", BEFORE, SD);
        for (i = 0u; i < count; i++) {
            out += sprintf(out, "A7{ A0{ 81 01 0A } 4F 09 A0 00 00 05 59 10 10 00 %02X A0{ 04 03 B0 01 %02X } %s%s} ", i, i, MSL, DOMAINS);
        }
        sprintf(out, "%s", END);
        if (count == 16u) {
            good(many);
        } else {
            refused(many, MEMORY, RFM_ELEMENT);
        }
    }
    /*
     * An object table that is full: not enough memory, at the element that wanted one
     * more. Five objects since the domain has one key set (no DES set '01') and the
     * object of its OTA counters; six let the domain in and fail at the RFM instance.
     */
    empty_card(5u);
    refused(BEFORE SD RFM END, MEMORY, SD_ELEMENT);
    empty_card(6u);
    refused(BEFORE SD RFM END, MEMORY, RFM_ELEMENT);
}

static void test_store_fails(void)
{
    unsigned at_domain = 0u;
    unsigned at_rfm = 0u;
    unsigned other = 0u;
    long limit;

    empty_card(32u);
    /* Every write of the installation in turn is the one that fails: memory-failure, wherever it was; a later key's counter among them. */
    for (limit = 0; limit < 4000; limit++) {
        write_limit = limit;
        install(BEFORE SD_WITH(INSTANCE KEYS_WITH(AES("01") KEY("02", "02", "85 05 00 00 00 00 07 ", COMPONENT("88", KEY_DATA, "")) AES("03"))) RFM END);
        write_limit = -1;
        if (installed) {
            break;
        }
        if (report.count == 0u) {
            continue;
        }
        if (report.status[report.count - 1u].status != URDOS_PE_MEMORY_FAILURE) {
            other++;
        } else if (report.status[report.count - 1u].identification == SD_ELEMENT) {
            at_domain++;
        } else if (report.status[report.count - 1u].identification == RFM_ELEMENT) {
            at_rfm++;
        }
    }
    CHECK(installed);
    CHECK_EQ_U(other, 0u);
    CHECK(at_domain > 0u && at_rfm > 0u);
}

/* ---- what the installation keeps of a secret once it is over ---- */

static void test_wiped(void)
{
    static const uint8_t key[] = { KEY_OCTETS };
    static const uint8_t pin[] = { 0x39, 0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32 };

    empty_card(32u);
    /* Refused after keyData, inside the component, inside the key, and the package cut short after it. */
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "87 01 80 ")))) END, VALUES, SD_ELEMENT);
    CHECK(!in_record(key, sizeof(key)));
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "") COMPONENT("88", KEY_DATA, "")))) END, FEATURE,
            SD_ELEMENT);
    CHECK(!in_record(key, sizeof(key)));
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA, "81 01 00 ")))) END, PARAMETER, SD_ELEMENT);
    CHECK(!in_record(key, sizeof(key)));
    /* Refused at the key's own value, which the reader had put together octet by octet. */
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "02", "", COMPONENT("88", KEY_DATA " " KEY_DATA " 00", "")))) END, FEATURE, SD_ELEMENT);
    CHECK(!in_record(key, sizeof(key)));
    {
        /* The package ends right after the key: whole, the key was copied out of what was fed; octet by octet, the reader put it together. */
        static uint8_t package[16384];
        size_t len = pkg_text(BEFORE SD RFM END, package, sizeof(package));
        size_t cut = 0u;

        while (cut + sizeof(key) <= len && memcmp(&package[cut], key, sizeof(key)) != 0) {
            cut++;
        }
        CHECK(len > 0u && cut + sizeof(key) <= len);
        cut += sizeof(key);
        run(package, cut, 0);
        CHECK(!installed && !in_record(key, sizeof(key)));
        run(package, cut, 1);
        CHECK(!installed && !in_record(key, sizeof(key)));
    }
    /* A PIN value read before a refusal inside its PIN codes. */
    refused(PKG_SMALL_HEADER PKG_SMALL_MF PKG_SMALL_PUK PKG_PIN_MF_OPEN "30{ 80 01 01 81 08 39 38 37 36 35 34 33 32 89 01 00 } } } } " END,
            PARAMETER, 3u);
    CHECK(!in_record(pin, sizeof(pin)));
}

/*
 * A23: a profile's RSA and ECC KeyObjects (TCA v3.4.1 clause 8.6.3, "keyCompontents") as key records,
 * checked by the crypto library as PUT KEY checks them: an RSA public key of 1024 bits at '73', one of
 * 2048 (its modulus in pieces), a CRT private key at '76', an ECC public key on P-256 with its reference
 * at '70'; the CASD's '74' and a version of no key feature-not-supported (MNO-SD-7 of TCA test case
 * 8.2.6.10 has its RSA keys at '74'); an even modulus a bad value; a key listed twice a bad value.
 */
static void test_key_records(void)
{
    static char even[6000];
    urdos_sd_record r;

#define RSA_PUBLIC(version, n) KEY("01", version, "", COMPONENT("A1", n, "") COMPONENT("A0", V_RSA1024_E, ""))
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(AES("01") RSA_PUBLIC("73", V_RSA1024_N))) END);
    CHECK(urdos_sd_record_read(&fs, 0u, 0x73u, 0x01u, &r) && r.count == 2u && r.c[0].type == 0xA1u && r.c[0].len == 128u &&
          r.c[1].type == 0xA0u && r.attr.access == 0x00u && r.attr.usage_len == 1u && r.attr.usage[0] == 0x18u);
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(RSA_PUBLIC("73", V_RSA2048_N))) END);
    CHECK(urdos_sd_record_read(&fs, 0u, 0x73u, 0x01u, &r) && r.c[0].len == 256u);
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "76", "", COMPONENT("A4", V_RSA1024_P, "") COMPONENT("A5", V_RSA1024_Q, "")
                                                               COMPONENT("A6", V_RSA1024_PQ, "") COMPONENT("A7", V_RSA1024_DP1, "")
                                                               COMPONENT("A8", V_RSA1024_DQ1, "")))) END);
    CHECK(urdos_sd_record_read(&fs, 0u, 0x76u, 0x01u, &r) && r.count == 5u);
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(KEY("01", "70", "", COMPONENT("B0", V_P256_Q, "") COMPONENT("F0", "00", "")))) END);
    CHECK(urdos_sd_record_read(&fs, 0u, 0x70u, 0x01u, &r) && r.count == 2u);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(RSA_PUBLIC("74", V_RSA1024_N))) END, FEATURE, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(RSA_PUBLIC("50", V_RSA1024_N))) END, FEATURE, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(RSA_PUBLIC("73", V_RSA1024_N) RSA_PUBLIC("73", V_RSA1024_N))) END, VALUES, SD_ELEMENT);
    /* The modulus made even: its last hex digit '0'. */
    strcpy(even, BEFORE SD_WITH(INSTANCE KEYS_WITH(RSA_PUBLIC("73", V_RSA1024_N))) END);
    {
        char *at = strstr(even, V_RSA1024_N);

        CHECK(at != NULL);
        if (at != NULL) {
            at[strlen(V_RSA1024_N) - 1u] = '0';
            refused(even, VALUES, SD_ELEMENT);
        }
    }
#undef RSA_PUBLIC
    urdos_wipe(&r, sizeof(r));
}

/*
 * CIC-03: CIC v2.1 clause 3.3.3, a PERSONALIZED domain with Authorized Management has no ancestor with it. The
 * MNO-SD of SD has it ('82 DC 00'): an AM SSD PERSONALIZED under it is refused invalid-parameter, SELECTABLE
 * or extradited to itself (a root) it is made; below a root with AM refused, below a root without AM made.
 */
#define AM_SSD(aid, extradite, lcs) SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID aid extradite PRIV("80 C0 00") "83 01 " lcs " " C9))
#define ROOT_SSD(aid, privileges) SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID aid aid PRIV(privileges) LCS C9))
static void test_am_hierarchy(void)
{
    empty_card(32u);
    refused(BEFORE SD AM_SSD(SECOND_AID, "", "0F") END, PARAMETER, SD_ELEMENT);
    good(BEFORE SD AM_SSD(SECOND_AID, "", "07") END);
    good(BEFORE SD AM_SSD(SECOND_AID, SECOND_AID, "0F") END);
    privileges_are(1u, 0x80u, 0xC0u, 0x00u);
    refused(BEFORE SD AM_SSD(SECOND_AID, SECOND_AID, "0F") AM_SSD(THIRD_AID, SECOND_AID, "0F") END, PARAMETER, SD_ELEMENT);
    good(BEFORE SD AM_SSD(SECOND_AID, SECOND_AID, "0F") AM_SSD(THIRD_AID, SECOND_AID, "07") END);
    good(BEFORE SD ROOT_SSD(SECOND_AID, "80 80 00") AM_SSD(THIRD_AID, SECOND_AID, "0F") END);
    privileges_are(2u, 0x80u, 0xC0u, 0x00u);
    /* Two levels: the AM is the root's, two steps up. */
    refused(BEFORE SD AM_SSD(SECOND_AID, SECOND_AID, "0F") SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID THIRD_AID SECOND_AID PRIV("80 80 00") LCS C9))
                AM_SSD("4F 08 A0 00 00 01 51 00 00 03 ", THIRD_AID, "0F") END,
            PARAMETER, SD_ELEMENT);
}

/*
 * openPersoData (TCA v3.4.1 clause 8.6.6): restrictParameter feature-not-supported (the card has no Restrict),
 * contactlessProtocolParameters read over, any other member a format error; openPersoData or catTpParameters
 * in another domain's element invalid-parameter (clauses 8.6.6, 8.6.7); catTpParameters read over.
 */
static void test_open_perso_data(void)
{
    empty_card(32u);
    good(BEFORE SD_WITH(INSTANCE KEYS "A4{ 04 03 81 01 00 } ") END);
    good(BEFORE SD_WITH(INSTANCE KEYS "A4{ } ") END);
    good(BEFORE SD_WITH(INSTANCE KEYS "A5{ 80 01 10 81 01 20 } ") END);
    good(BEFORE SD_WITH(INSTANCE KEYS "A4{ 04 01 00 } A5{ 80 01 10 81 01 20 } ") END);
    refused(BEFORE SD_WITH(INSTANCE KEYS "A4{ D9 01 40 } ") END, FEATURE, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS "A4{ D9 01 40 04 01 00 } ") END, FEATURE, SD_ELEMENT);
    refused(BEFORE SD_WITH(INSTANCE KEYS "A4{ 02 01 00 } ") END, FORMAT, SD_ELEMENT);
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES LCS C9) "A4{ } ") END, PARAMETER, SD_ELEMENT);
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES LCS C9) "A4{ 04 01 00 } ") END, PARAMETER, SD_ELEMENT);
    refused(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES LCS C9) "A5{ 80 01 10 81 01 20 } ") END, PARAMETER,
            SD_ELEMENT);
    good(BEFORE SD SD_WITH(INSTANCE_WITH(LOAD_AID CLASS_AID SECOND_AID SSD_PRIVILEGES LCS C9)) END);
}

/*
 * A profile's keyAccess reaches the keys of an SCP03 key set (TCA v3.4.1 clause 8.6.3), so a
 * profile gives the LwM2M Bootstrap application its set of '02' (core/src/lwm2m_boot.c) and the
 * domain holding it never opens with it (core/src/domain.c); a set of '00' is the domain's and
 * not the application's; SCP80's keyAccess is ignored ("shall be ignored by the eUICC when the
 * KeyObject transports such keys"); an access of no row of GPCS v2.4 Table 11-19 is bad-values.
 */
#define AES_ACCESS(id, version, access) \
    KEY_WITH("95 01 18 96 01 " access " 82 01 " id " 83 01 " version " 30{ " COMPONENT("88", KEY_DATA, "") "} ")
#define SCP03_SET(access) AES_ACCESS("01", "30", access) AES_ACCESS("02", "30", access) AES_ACCESS("03", "30", access)

static void test_key_access_scp03(void)
{
    urdos_sd_keyset set;
    urdos_scp03_keys keys;
    uint8_t version = 0u;
    uint8_t k;

    empty_card(32u);
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(AES("01") AES("02") SCP03_SET("02"))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 0x30u, &set));
    for (k = 0u; k < 3u; k++) {
        CHECK(set.keys[k].attr.access == URDOS_SD_ACCESS_APPLICATIONS && set.keys[k].attr.access_given == 1u);
    }
    CHECK(urdos_lwm2m_keyset_ours(&set, &keys));
    CHECK(!urdos_domain_key_set(&fs, 0u, 0x30u, &keys, &version));
    CHECK(!urdos_domain_key_set(&fs, 0u, 0x00u, &keys, &version));
    empty_card(32u);
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(AES("01") AES("02") SCP03_SET("00"))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 0x30u, &set) && set.keys[2].attr.access == URDOS_SD_ACCESS_ANY);
    CHECK(!urdos_lwm2m_keyset_ours(&set, &keys));
    CHECK(urdos_domain_key_set(&fs, 0u, 0x30u, &keys, &version) && version == 0x30u);
    empty_card(32u);
    good(BEFORE SD_WITH(INSTANCE KEYS_WITH(AES_ACCESS("01", "02", "02") AES("02"))) END);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 0x02u, &set) && set.keys[0].attr.access == URDOS_SD_ACCESS_ANY && set.keys[0].attr.access_given == 0u);
    empty_card(32u);
    refused(BEFORE SD_WITH(INSTANCE KEYS_WITH(AES("01") AES("02") SCP03_SET("03"))) END, URDOS_PE_BAD_VALUES, SD_ELEMENT);
    urdos_wipe(&set, sizeof(set));
    urdos_wipe(&keys, sizeof(keys));
    printf("pkg_sd: a profile's keyAccess '02' makes an SCP03 set the LwM2M application's and not the domain's; SCP80's ignored\n");
}

void test_pkg_sd(void)
{
    test_key_access_scp03();
    test_am_hierarchy();
    test_open_perso_data();
    test_installed();
    test_key_records();
    test_domain_parameters();
    test_rfm_installed();
    test_sd_refused();
    test_isd_a_aid_refused();
    test_rfm_refused();
    test_not_mandated();
    test_privileges_installed();
    test_platform_aids_refused();
    test_pieces();
    test_limits();
    test_store_fails();
    test_wiped();
}
