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

/* UrdOS tests: a card on a reference image, and a run() that holds every answer against Table 10.16. */
#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "internal.h"
#include "urdos/mask.h"
#include "urdos/platform.h"
#include "urdos/sqn.h"
#include "urdos/cla.h"
#include "urdos/sw_by_command.h"
#include "urdos/aka.h"
#include "urdos/bertlv.h"
#include "support.h"
#include "urdos/sd.h"
#include "urdos/slice.h"
#include "urdos/scws.h"
#include "urdos/usat_machine.h"

test_storage test_store;
urdos_fs ref_fs;
/* The transaction an image is made in. */
static urdos_tx image_tx;
static urdos_tx *image_txp;
test_tree tree;
urdos_card card;
uint8_t out[URDOS_RESPONSE_MAX + 2u];
size_t out_len;

static bool st_read(void *ctx, uint32_t at, uint8_t *bytes, size_t len)
{
    test_storage *storage = ctx;

    if (len > storage->api.size || at > storage->api.size - len) {
        return false;
    }
    memcpy(bytes, &storage->bytes[at], len);
    return true;
}

static bool st_write(void *ctx, uint32_t at, const uint8_t *bytes, size_t len)
{
    test_storage *storage = ctx;

    if (storage->refuse_writes || len > storage->api.size || at > storage->api.size - len) {
        return false;
    }
    memcpy(&storage->bytes[at], bytes, len);
    storage->writes++;
    return true;
}

void test_storage_reset(test_storage *storage, uint32_t size)
{
    memset(storage->bytes, 0xA5, sizeof(storage->bytes));
    storage->api.ctx = storage;
    storage->api.size = size;
    storage->api.read = st_read;
    storage->api.write = st_write;
    storage->api.tx = NULL;
    storage->api.room = NULL;
    storage->refuse_writes = false;
    storage->writes = 0u;
}

size_t hex_bytes(const char *hex, uint8_t *bytes, size_t cap)
{
    size_t n = 0u;
    int high = -1;

    for (; *hex != '\0'; hex++) {
        int value;

        if (isspace((unsigned char)*hex)) {
            continue;
        }
        value = isdigit((unsigned char)*hex) ? *hex - '0' : toupper((unsigned char)*hex) - 'A' + 10;
        if (high < 0) {
            high = value;
        } else if (n < cap) {
            bytes[n++] = (uint8_t)((high << 4) | value);
            high = -1;
        }
    }
    return n;
}

/* ---- the reference image ---- */

static const uint8_t USIM_NAME[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
static const uint8_t ISIM_NAME[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x04, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
/* A name of the proprietary category that nobody registered (ISO/IEC 7816-5 category 'F'). */
static const uint8_t FOREIGN_NAME[] = { 0xF0, 0x00, 0x00, 0x00, 0x01, 0x10, 0x04, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
static unsigned image_options;
test_tuak_shape test_image_tuak = { TEST_TUAK_K, TEST_TUAK_TOPC, 0x00u, 1u };
test_aka_layout test_image_aka = { TEST_AKA_TEST, TEST_AKA_TEST, 0u, NULL, NULL, NULL, NULL };
const char *test_image_seed = TEST_SEED;
const char *test_image_routing = "F0FFFFFF";
const char *test_image_suci_info = "A0020000";
const char *test_image_supi_nai = "";
test_suci_shape test_image_suci_shape = TEST_SUCI_WHOLE;
static test_backing image_backing;
#define CARD_LOGICAL_PAGES 64u
/*
 * 2 * 104, SLICE_LOGICAL_PAGES below: 2 * 106. MAIN-L2: 2 * TEST_SLICE_LOGICAL_PAGES_MAX, the most a slice
 * is made with (test_slice_logical_pages); the store is formatted and mounted with the pages it has.
 */
static uint16_t card_map[2u * TEST_SLICE_LOGICAL_PAGES_MAX];
flash_model card_flash;
const urdos_store_cipher *test_store_cipher;
urdos_store card_store;

/*
 * With TEST_ON_SLICE_* the image is the profile of slot 0 of a platform (urdos/platform.h) on the store: the
 * platform owns the transaction and the pages, the image's file system is mounted on the profile's slice. The store
 * is larger by what the platform takes for itself (its tables, the eUICC's identity), so the profile's room is backed
 * whole and a test meets the end of the file system's region before the end of the pages, as on the other backings.
 */
/*
 * 96 to 104. A domain's OTA counters are an object of 252 octets made with it: the five domains of
 * TEST_IMAGE_SD_CMD's image take about six pages more, the ISD-A's on the platform one or two, and the
 * package areas of tests/test_sd_load.c and tests/test_sd_install.c found no page left for their load files.
 */
/*
 * A403: 104 to 106. Format version 3 of the store keeps a checksum of 8 octets a page, 4 more: a page holds 228
 * octets with the tag (232 with a checksum of 4) and 236 in clear (240), and the platform's unit is a page. 106 pages
 * give back the octets 104 pages held with a checksum of 4 (106 x 228 = 24,168 against 104 x 232 = 24,128; 106 x 236
 * against 104 x 240) and no more, so a test that meets the end of the room meets it at the same point; without them
 * the load files of tests/test_sd_load.c, tests/test_sd_install.c and tests/test_elf_upgrade.c find no page left.
 */
#define SLICE_LOGICAL_PAGES_DEFAULT 106u
/*
 * MAIN-L2: the logical pages of the image made last with a slice backing, from
 * test_slice_logical_pages (support.h) when it was made and kept with it, so that a power cycle mounts
 * the store with the pages it was formatted with. Main's own tests leave the knob at 0 and keep 106.
 */
unsigned test_slice_logical_pages;
static unsigned slice_logical_pages = SLICE_LOGICAL_PAGES_DEFAULT;
#define SLICE_LOGICAL_PAGES slice_logical_pages
#define SLICE_UNITS 63u
static urdos_platform card_platform;
static urdos_profile card_profile;
/* The platform's room table: CARD_SHAPE's 16 units, or SECOND_PLATFORM_ROOM with TEST_IMAGE_SECOND_PROFILE. */
static uint16_t platform_table[38];
static uint8_t platform_bits[(TEST_SLICE_LOGICAL_PAGES_MAX + 7u) / 8u];
static uint16_t profile_table[SLICE_UNITS];
/* The default file system, in the platform's second slot; open only while it is made. */
static urdos_profile default_profile;
static uint16_t default_table[4];
static urdos_fs default_fs;
/* Objects 4 to 5, 8 to 9 below: the object of the OTA counters of a domain the tests make on the platform. */
static const urdos_platform_shape CARD_SHAPE = { 16u, 2u, 16u, 5u, 2u, 0u };
/* 0, or the objects the platform's file system of the next image is formatted with (support.h). */
unsigned test_platform_objects;
/*
 * With TEST_IMAGE_SECOND_PROFILE: three slots, and the platform's room for profiles' metadata and notifications
 * (38 units), taken from the promise of the image's profile, which uses far less than SLICE_UNITS.
 */
#define SECOND_PLATFORM_ROOM 38u
/* 36 to 42, so that the profile's file system keeps its room beside its five domains' OTA counters (252 octets each). */
#define SECOND_FIRST_ROOM 42u
static const urdos_platform_shape CARD_SHAPE_THREE = { SECOND_PLATFORM_ROOM, 2u, 32u, 9u, 3u, 0u };
/* TEST_IMAGE_SECOND_PROFILE's profile, while it is made. */
#define SECOND_ROOM 6u
static urdos_profile second_profile;
static uint16_t second_table[SECOND_ROOM];
static urdos_fs second_fs;

static bool on_slice(void)
{
    return image_backing == TEST_ON_SLICE_PAGE || image_backing == TEST_ON_SLICE_SECTOR;
}

static bool erased_by_page(void)
{
    return image_backing == TEST_ON_STORE_PAGE || image_backing == TEST_ON_SLICE_PAGE;
}

const char *test_backing_name(test_backing backing)
{
    static const char *const names[] = { "buffer", "page store", "sector store", "slice of the page store", "slice of the sector store" };

    return names[backing];
}

test_backing test_stored_backing(unsigned b)
{
    static const test_backing stored[] = TEST_BACKINGS_STORED;

    return stored[b % TEST_BACKINGS_STORED_COUNT];
}

const char *test_stored_name(unsigned b)
{
    static const char *const names[] = { "page", "sector", "slice of the page", "slice of the sector" };

    return names[b % TEST_BACKINGS_STORED_COUNT];
}

unsigned test_slice_pages_left = TEST_SLICE_PAGES_ALL;
static urdos_slice_alloc platform_alloc;

/* The platform's own giving of a page, behind the limit a test sets. */
static bool limited_alloc(void *owner, uint16_t *page)
{
    if (test_slice_pages_left == 0u) {
        return false;
    }
    if (test_slice_pages_left != TEST_SLICE_PAGES_ALL) {
        test_slice_pages_left--;
    }
    return platform_alloc(owner, page);
}

void test_slice_pages(unsigned left)
{
    test_slice_pages_left = left;
    /* The platform makes the profile's slice again after an abort, with its own function: put behind the limit each time. */
    if (card_profile.open && card_profile.slice.alloc != limited_alloc) {
        platform_alloc = card_profile.slice.alloc;
        card_profile.slice.alloc = limited_alloc;
    }
}

struct urdos_platform *test_card_platform(void)
{
    return (image_backing != TEST_ON_BUFFER && on_slice()) ? &card_platform : NULL;
}

static uint16_t card_logical(void)
{
    return (uint16_t)(on_slice() ? SLICE_LOGICAL_PAGES : CARD_LOGICAL_PAGES);
}

static urdos_platform_memory platform_memory(void)
{
    /* MAIN-L2: the bits of the pages the slice has (14 octets for 106, as before), out of the array for the most. */
    urdos_platform_memory m = { platform_table, (uint16_t)(sizeof(platform_table) / sizeof(platform_table[0])), platform_bits,
                                (uint16_t)((SLICE_LOGICAL_PAGES + 7u) / 8u) };

    return m;
}

/* The tests' identity into the platform (support.h), inside the transaction that is open. */
static bool eid_and_keys(void)
{
    static uint8_t octets[400];
    uint8_t ci[2u * URDOS_PLATFORM_CI_RECORD];
    uint8_t curve;
    bool ok;

    ok = hex_bytes(TEST_EID, octets, sizeof(octets)) == 16u && urdos_platform_put(&card_platform, URDOS_PLATFORM_EID, octets, 16u) == URDOS_PLATFORM_OK;
    memset(ci, 0, sizeof(ci));
    for (curve = 1u; curve <= 2u; curve++) {
        uint8_t *record = &ci[(curve - 1u) * URDOS_PLATFORM_CI_RECORD];
        unsigned eum;

        record[0] = curve;
        record[1] = 20u;
        memset(&record[2], 0xC0 + curve, 20u);
        record[22] = 0x04u;
        memset(&record[23], 0x50 + curve, 64u);
        for (eum = 0u; eum < 2u; eum++) {
            uint16_t len = (eum != 0u) ? (uint16_t)TEST_CERT_EUM_LEN : (uint16_t)TEST_CERT_EUICC_LEN;
            urdos_platform_item item = (curve == 1u) ? ((eum != 0u) ? URDOS_PLATFORM_CERT_EUM_NIST : URDOS_PLATFORM_CERT_EUICC_NIST)
                                                     : ((eum != 0u) ? URDOS_PLATFORM_CERT_EUM_BRP : URDOS_PLATFORM_CERT_EUICC_BRP);

            /* '30 82' and the length of what follows: one DER value, as a certificate is. */
            octets[0] = 0x30u;
            octets[1] = 0x82u;
            octets[2] = (uint8_t)((len - 4u) >> 8);
            octets[3] = (uint8_t)(len - 4u);
            memset(&octets[4], TEST_CERT_FILL(eum != 0u, curve), (size_t)len - 4u);
            ok = ok && urdos_platform_put(&card_platform, item, octets, len) == URDOS_PLATFORM_OK;
        }
        memset(octets, 0x70 + curve, URDOS_PLATFORM_KEY_LEN);
        ok = ok && urdos_platform_key_put(&card_platform, curve, octets) == URDOS_PLATFORM_OK;
    }
    return ok && urdos_platform_put(&card_platform, URDOS_PLATFORM_CI_KEYS, ci, sizeof(ci)) == URDOS_PLATFORM_OK;
}

/* TEST_IMAGE_SECOND_PROFILE: slot 2, an MF and its EF.ICCID, disabled and described. Inside the transaction. */
static bool second_profile_made(void)
{
    urdos_file_spec spec;
    urdos_node mf = URDOS_NODE_NONE;
    urdos_node ef = URDOS_NODE_NONE;
    uint8_t iccid[URDOS_PROFILE_ICCID_LEN];
    bool ok;

    if (urdos_platform_profile_create(&card_platform, TEST_SLOT_SECOND, SECOND_ROOM) != URDOS_PLATFORM_OK ||
        urdos_platform_profile_open(&card_platform, TEST_SLOT_SECOND, &second_profile, second_table, SECOND_ROOM) != URDOS_PLATFORM_OK) {
        return false;
    }
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_MF;
    spec.fid = 0x3F00u;
    spec.parent = URDOS_NODE_NONE;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.link = URDOS_NODE_NONE;
    spec.shareable = true;
    ok = urdos_fs_format(&second_fs, &second_profile.slice.storage, 4u, 0u, 1u) == URDOS_FS_OK && urdos_fs_create(&second_fs, &spec, &mf) == URDOS_FS_OK;
    spec.kind = URDOS_FILE_EF_TRANSPARENT;
    spec.fid = 0x2FE2u;
    spec.parent = mf;
    spec.size = URDOS_PROFILE_ICCID_LEN;
    ok = ok && urdos_fs_create(&second_fs, &spec, &ef) == URDOS_FS_OK && hex_bytes(TEST_ICCID_SECOND, iccid, sizeof(iccid)) == sizeof(iccid) &&
         urdos_fs_write(&second_fs, ef, 0u, iccid, sizeof(iccid)) &&
         urdos_platform_profile_describe(&card_platform, TEST_SLOT_SECOND, iccid, 2u, 0u) == URDOS_PLATFORM_OK &&
         urdos_platform_profile_set_state(&card_platform, TEST_SLOT_SECOND, URDOS_PROFILE_DISABLED) == URDOS_PLATFORM_OK;
    urdos_platform_profile_close(&second_profile);
    return ok;
}

/* The platform on the mounted store and its profile 0 opened; with `empty` both are made, in a transaction left open. */
static bool platform_open(bool empty)
{
    const urdos_storage *below = urdos_store_storage(&card_store);
    urdos_platform_memory m = platform_memory();
    uint32_t unit = below->size / SLICE_LOGICAL_PAGES;
    uint8_t iccid[URDOS_PROFILE_ICCID_LEN];

    memset(&card_profile, 0, sizeof(card_profile));
    if (empty) {
        const urdos_platform_shape *shape = ((image_options & TEST_IMAGE_SECOND_PROFILE) != 0u) ? &CARD_SHAPE_THREE : &CARD_SHAPE;
        /* A test that asks for more objects on the platform's file system (test_platform_objects) gets them. */
        urdos_platform_shape asked = *shape;

        if (test_platform_objects != 0u) {
            asked.objects = (uint16_t)test_platform_objects;
            shape = &asked;
        }
        if (urdos_platform_format(&card_platform, below, unit, shape, &m) != URDOS_PLATFORM_OK || !urdos_tx_begin(&card_platform.tx) ||
            ((image_options & TEST_IMAGE_NO_DEFAULT_FS) == 0u &&
             urdos_platform_default_create(&card_platform, 1u, &default_profile, default_table, 4u, &default_fs) != URDOS_PLATFORM_OK)) {
            return false;
        }
        urdos_platform_profile_close(&default_profile);
        if (urdos_platform_profile_create(&card_platform, 0u, ((image_options & TEST_IMAGE_SECOND_PROFILE) != 0u) ? SECOND_FIRST_ROOM : SLICE_UNITS) !=
                URDOS_PLATFORM_OK ||
            urdos_platform_profile_set_state(&card_platform, 0u, URDOS_PROFILE_ENABLED) != URDOS_PLATFORM_OK || !eid_and_keys() ||
            /* The image's profile as the registry knows it: the ICCID of its EF.ICCID (8988201234567890123), operational, no rule. */
            hex_bytes(TEST_ICCID, iccid, sizeof(iccid)) != sizeof(iccid) ||
            urdos_platform_profile_describe(&card_platform, 0u, iccid, 2u, 0u) != URDOS_PLATFORM_OK ||
            /* The image's profile is made with the card; the second profile of TEST_IMAGE_SECOND_PROFILE is as if loaded in the field. */
            urdos_platform_profile_preinstalled(&card_platform, 0u) != URDOS_PLATFORM_OK ||
            ((image_options & TEST_IMAGE_SECOND_PROFILE) != 0u && !second_profile_made())) {
            return false;
        }
    } else {
        /* The card mounts its file system itself (urdos_card_set_platform): the enabled profile's, or the default one. */
        return urdos_platform_mount(&card_platform, below, unit, &m) == URDOS_PLATFORM_OK;
    }
    return urdos_platform_profile_open(&card_platform, 0u, &card_profile, profile_table, SLICE_UNITS) == URDOS_PLATFORM_OK;
}

bool test_disable_profile(void)
{
    if (image_backing == TEST_ON_BUFFER || !on_slice()) {
        return false;
    }
    if (!urdos_tx_begin(&card_platform.tx) ||
        urdos_platform_profile_set_state(&card_platform, 0u, URDOS_PROFILE_DISABLED) != URDOS_PLATFORM_OK || !urdos_tx_commit(&card_platform.tx)) {
        return false;
    }
    return power_cycle();
}
static const uint8_t PINS_MF[] = { 0x01, 0x0A, 0x0B };
static const uint8_t PINS_ADF[] = { 0x81, 0x01, 0x0A, 0x0B };
/* With TEST_IMAGE_UNIVERSAL: the same with the universal PIN after PIN 1. */
static const uint8_t PINS_MF_UNIVERSAL[] = { 0x01, 0x11, 0x0A, 0x0B };
static const uint8_t PINS_ADF_UNIVERSAL[] = { 0x81, 0x01, 0x11, 0x0A, 0x0B };

/* With TEST_IMAGE_UNIVERSAL: is a parent the USIM or a directory in it? */
static bool in_usim(urdos_node parent)
{
    urdos_file_info info;
    unsigned depth;

    for (depth = 0u; depth < 8u && parent != URDOS_NODE_NONE; depth++) {
        if (parent == tree.usim) {
            return true;
        }
        if (!urdos_fs_info(&ref_fs, parent, &info)) {
            return false;
        }
        parent = info.parent;
    }
    return false;
}

/* With TEST_IMAGE_UNIVERSAL: a file of the USIM references SE 01's record r and SE 00's record r + 8 (Table 9.0c). */
static void by_se(urdos_file_spec *spec)
{
    if ((image_options & TEST_IMAGE_UNIVERSAL) == 0u || spec->arr_fid != 0x6F06u || spec->kind == URDOS_FILE_EF_BER_TLV ||
        tree.usim == URDOS_NODE_NONE || !in_usim(spec->parent)) {
        return;
    }
    spec->arr_se_count = 2u;
    spec->arr_se_id[0] = 0x01u;
    spec->arr_se_record[0] = spec->arr_record;
    spec->arr_se_id[1] = 0x00u;
    spec->arr_se_record[1] = (uint8_t)(spec->arr_record + 8u);
}

/* Which files of the image are not shareable: those made for it, always, and what an option names. */
static bool alone(uint8_t kind, uint16_t fid, urdos_node parent, const uint8_t *name, uint8_t name_len)
{
    bool usim = kind == URDOS_FILE_ADF && name_len == sizeof(USIM_NAME) && memcmp(name, USIM_NAME, name_len) == 0;

    if (fid == 0x6F3Cu || fid == 0x5F3Du || fid == 0x4F22u) {
        return true;
    }
    if ((image_options & TEST_IMAGE_MF_AND_USIM_ALONE) != 0u && (kind == URDOS_FILE_MF || usim)) {
        return true;
    }
    return (image_options & TEST_IMAGE_SOME_ALONE) != 0u && (usim || fid == 0x7F10u || (fid == 0x2F06u && parent == tree.mf));
}

static urdos_node directory(uint8_t kind, uint16_t fid, urdos_node parent, uint16_t arr_fid, const uint8_t *name, uint8_t name_len,
                            const uint8_t *pins, uint8_t pin_count)
{
    urdos_file_spec spec;
    urdos_node node = URDOS_NODE_NONE;

    memset(&spec, 0, sizeof(spec));
    spec.kind = kind;
    spec.shareable = !alone(kind, fid, parent, name, name_len);
    spec.fid = fid;
    spec.parent = parent;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = arr_fid;
    spec.arr_record = 1u;
    spec.df_name = name;
    spec.df_name_len = name_len;
    spec.pin_refs = pins;
    spec.pin_ref_count = pin_count;
    if ((image_options & TEST_IMAGE_UNIVERSAL) != 0u && pins == PINS_MF) {
        spec.pin_refs = PINS_MF_UNIVERSAL;
        spec.pin_ref_count = sizeof(PINS_MF_UNIVERSAL);
    } else if ((image_options & TEST_IMAGE_UNIVERSAL) != 0u && pins == PINS_ADF) {
        spec.pin_refs = PINS_ADF_UNIVERSAL;
        spec.pin_ref_count = sizeof(PINS_ADF_UNIVERSAL);
    }
    spec.link = URDOS_NODE_NONE;
    by_se(&spec);
    if ((image_options & TEST_IMAGE_UNIVERSAL) != 0u && kind == URDOS_FILE_ADF) {
        /* TS 102 230-2 v17.5 clause 6.7.4.3 step 3: the application's '8B' by SE, SE 01 with PIN 1, SE 00 with the universal PIN. */
        spec.arr_record = 4u;
        spec.arr_se_count = 2u;
        spec.arr_se_id[0] = 0x01u;
        spec.arr_se_record[0] = 4u;
        spec.arr_se_id[1] = 0x00u;
        spec.arr_se_record[1] = 5u;
    }
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &node), URDOS_FS_OK);
    return node;
}

typedef struct {
    uint8_t kind;
    uint16_t fid;
    uint8_t sfi_mode;
    uint8_t sfi;
    uint8_t lcs;
    uint8_t special;
    uint16_t arr_fid;
    uint8_t arr_record;
    uint32_t size;
    uint16_t record_length;
    uint8_t record_count;
    const char *content; /* hex */
} ef_spec;

static urdos_node ef(urdos_node parent, const ef_spec *e)
{
    static uint8_t content[2048]; /* 2048 for the hybrid SUCI key */
    urdos_file_spec spec;
    urdos_node node = URDOS_NODE_NONE;
    size_t n;

    memset(&spec, 0, sizeof(spec));
    spec.kind = e->kind;
    spec.shareable = !alone(e->kind, e->fid, parent, NULL, 0u);
    spec.fid = e->fid;
    spec.parent = parent;
    spec.sfi_mode = e->sfi_mode;
    spec.sfi = e->sfi;
    spec.lcs = e->lcs;
    spec.special = e->special;
    spec.arr_fid = e->arr_fid;
    spec.arr_record = e->arr_record;
    spec.size = e->size;
    spec.record_length = e->record_length;
    spec.record_count = e->record_count;
    spec.link = URDOS_NODE_NONE;
    by_se(&spec);
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &node), URDOS_FS_OK);
    if (e->content != NULL) {
        n = hex_bytes(e->content, content, sizeof(content));
        CHECK(urdos_fs_write(&ref_fs, node, 0u, content, n));
    }
    return node;
}

static void secret(uint8_t kind, uint8_t key_ref, urdos_node context, uint8_t flags, uint8_t max, uint8_t unblock_ref, const char *value)
{
    urdos_pin_info pin;

    memset(&pin, 0, sizeof(pin));
    pin.kind = kind;
    pin.key_ref = key_ref;
    pin.context = context;
    pin.flags = flags;
    pin.tries_max = max;
    pin.tries_left = max;
    pin.unblock_ref = unblock_ref;
    CHECK_EQ_U(hex_bytes(value, pin.value, sizeof(pin.value)), URDOS_PIN_VALUE_SIZE);
    CHECK_EQ_U(urdos_fs_pin_create(&ref_fs, &pin), URDOS_FS_OK);
}

#define TR URDOS_FILE_EF_TRANSPARENT
#define LF URDOS_FILE_EF_LINEAR_FIXED
#define CY URDOS_FILE_EF_CYCLIC
#define BT URDOS_FILE_EF_BER_TLV
#define ACT URDOS_LCS_ACTIVATED

void test_bertlv_initial(uint8_t *objects)
{
    static const uint8_t block[16] = { 0x80, 0x0E, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D };
    size_t at = 0u;
    unsigned i;

    objects[at++] = 0x81u;
    objects[at++] = 0x02u;
    objects[at++] = 0x01u;
    objects[at++] = 0x02u;
    objects[at++] = 0xA2u;
    objects[at++] = 0x82u;
    objects[at++] = 0x05u;
    objects[at++] = 0xA0u;
    for (i = 0u; i < 90u; i++) {
        memcpy(&objects[at], block, sizeof(block));
        at += sizeof(block);
    }
    objects[at++] = 0x83u;
    objects[at++] = 0x00u;
}

/* One application's own parameters: the test algorithm with its key, Milenage, or Tuak in the shape of test_image_tuak. */
static void own_parameters(urdos_node adf, uint8_t kind, bool usim)
{
    static const uint8_t zeros[URDOS_SQN_ARRAY];
    const bool layout = (image_options & TEST_IMAGE_AKA_LAYOUT) != 0u;
    const uint8_t *numbers = (layout && test_image_aka.source_array != NULL) ? test_image_aka.source_array : zeros;
    const char *rules = (layout && test_image_aka.source_rules != NULL) ? test_image_aka.source_rules : "02" "000010000000" "000010000000";
    uint8_t key[URDOS_AKA_KEY_LEN];

    if (kind == TEST_AKA_TUAK) {
        uint8_t parameters[URDOS_AKA_TUAK_SIZE];
        size_t key_len;

        /* K in a field of 32, TOPc, the length of K, numberOfKeccak, then sqnOptions, sqnDelta and sqnAgeLimit. */
        memset(parameters, 0, sizeof(parameters));
        key_len = hex_bytes(test_image_tuak.key, parameters, 32u);
        CHECK(key_len == 16u || key_len == 32u);
        CHECK_EQ_U(hex_bytes(test_image_tuak.topc, &parameters[URDOS_AKA_TUAK_AT_TOPC], 32u), 32u);
        parameters[URDOS_AKA_TUAK_AT_KEY_LEN] = (uint8_t)key_len;
        parameters[URDOS_AKA_TUAK_AT_ITERATIONS] = test_image_tuak.iterations;
        CHECK_EQ_U(hex_bytes(rules, &parameters[URDOS_AKA_TUAK_AT_SQN_OPTIONS], URDOS_AKA_RULES_LEN), URDOS_AKA_RULES_LEN);
        CHECK_EQ_U(urdos_aka_create_tuak(&ref_fs, adf, test_image_tuak.options, parameters, numbers), URDOS_FS_OK);
    } else if (kind == TEST_AKA_MILENAGE) {
        uint8_t parameters[URDOS_AKA_MILENAGE_SIZE];

        /* K, OPc, r1 to r5, c1 to c5 as TS 35.206 has them, then sqnOptions, sqnDelta, sqnAgeLimit. */
        CHECK_EQ_U(hex_bytes(usim ? TEST_MILENAGE_K TEST_MILENAGE_OPC : TEST_ISIM_MILENAGE_K TEST_ISIM_MILENAGE_OPC, parameters, 32u), 32u);
        CHECK_EQ_U(hex_bytes("4000204060"
                             "00000000000000000000000000000000" "00000000000000000000000000000001"
                             "00000000000000000000000000000002" "00000000000000000000000000000004"
                             "00000000000000000000000000000008", &parameters[32], 85u), 85u);
        CHECK_EQ_U(hex_bytes(rules, &parameters[URDOS_AKA_MILENAGE_AT_SQN_OPTIONS], URDOS_AKA_RULES_LEN), URDOS_AKA_RULES_LEN);
        CHECK_EQ_U(urdos_aka_create_milenage(&ref_fs, adf, 0x00u, parameters, numbers), URDOS_FS_OK);
    } else {
        CHECK_EQ_U(hex_bytes(usim ? TEST_USIM_KEY : TEST_ISIM_KEY, key, sizeof(key)), URDOS_AKA_KEY_LEN);
        CHECK_EQ_U(urdos_aka_create(&ref_fs, adf, URDOS_AKA_USIM_TEST, usim ? 0x02u : 0x01u, key, sizeof(key)), URDOS_FS_OK);
    }
}

/* MAIN-L2: the logical pages the next slice is made with: 106, or what test_slice_logical_pages asks, up to the most. */
static unsigned slice_pages_asked(void)
{
    if (test_slice_logical_pages == 0u) {
        return SLICE_LOGICAL_PAGES_DEFAULT;
    }
    CHECK(test_slice_logical_pages >= SLICE_LOGICAL_PAGES_DEFAULT && test_slice_logical_pages <= TEST_SLICE_LOGICAL_PAGES_MAX);
    if (test_slice_logical_pages < SLICE_LOGICAL_PAGES_DEFAULT || test_slice_logical_pages > TEST_SLICE_LOGICAL_PAGES_MAX) {
        return SLICE_LOGICAL_PAGES_DEFAULT;
    }
    return test_slice_logical_pages;
}

/*
 * The flash under a slice of slice_logical_pages. For 106: 240 pages of 256, or 18 sectors of 4096, as before MAIN-L2.
 * For more (MAIN-L2, a form measured green from 224 to 352 logical pages): two pages for each logical page and 40
 * more on the page store, (2 x 256 + 40) x 256 = 141,312 octets for 256; on the sector store the same with a sector's
 * pages of slack and rounded up to whole sectors, 38 x 4096 = 155,648 octets for 256.
 */
static uint32_t slice_flash_size(bool by_page)
{
    const uint32_t n = slice_logical_pages;

    if (n == SLICE_LOGICAL_PAGES_DEFAULT) {
        return by_page ? 240u * 256u : 18u * 4096u;
    }
    return by_page ? (2u * n + 40u) * 256u : ((2u * n + 95u + 15u) / 16u) * 4096u;
}
_Static_assert((2u * TEST_SLICE_LOGICAL_PAGES_MAX + 40u) * 256u <= FLASH_MODEL_BYTES, "the flash model holds the largest slice's page store");
_Static_assert(((2u * TEST_SLICE_LOGICAL_PAGES_MAX + 95u + 15u) / 16u) * 4096u <= FLASH_MODEL_BYTES,
               "the flash model holds the largest slice's sector store");

void test_image_build(void)
{
    static uint8_t big[300];
    urdos_file_spec link;
    size_t i;

    const urdos_storage *where = &test_store.api;

    test_storage_reset(&test_store, TEST_STORAGE_SIZE);
    if (image_backing != TEST_ON_BUFFER) {
        uint32_t erase_unit = erased_by_page() ? 256u : 4096u;

        if (on_slice()) {
            slice_logical_pages = slice_pages_asked();
            flash_model_init(&card_flash, slice_flash_size(erased_by_page()), 256u, erase_unit);
        } else {
            flash_model_init(&card_flash, erased_by_page() ? 160u * 256u : 12u * 4096u, 256u, erase_unit);
        }
        card_flash.api.cipher = test_store_cipher;
        CHECK_EQ_U(urdos_store_format(&card_store, &card_flash.api, card_map, card_logical()), URDOS_STORE_OK);
        where = urdos_store_storage(&card_store);
        if (on_slice()) {
            /* The platform's transaction is open from here: a slice takes no write outside it, the format's included. */
            CHECK(platform_open(true));
            where = &card_profile.slice.storage;
        }
    }
    CHECK_EQ_U(urdos_fs_format(&ref_fs, where, (uint16_t)((((image_options & TEST_IMAGE_SUCI) != 0u) ? 66u : 52u) +
                                                           (((image_options & TEST_IMAGE_BERTLV) != 0u) ? 3u : 0u) +
                                                           (((image_options & TEST_IMAGE_RFM) != 0u) ? 11u : 0u) +
                                                           (((image_options & TEST_IMAGE_SC484) != 0u) ? 4u : 0u) +
                                                           /* DF '7F50' and the Access Rule Files of tests/test_ara.c. */
                                                           (((image_options & TEST_IMAGE_ARA) != 0u) ? 18u : 0u) +
                                                           /* EF GBABP, EF GBANL, EF MSK and EF MUK. */
                                                           (((image_options & TEST_IMAGE_MBMS) != 0u) ? 4u : 0u)),
                               ((image_options & TEST_IMAGE_UNIVERSAL) != 0u) ? 11u : 9u,
                               /* One more for each domain, the object of its OTA counters made with it. */
                               (uint16_t)((((image_options & TEST_IMAGE_RFM) != 0u) ? 11u : 6u) +
                                              (((image_options & TEST_IMAGE_DOMAINS) != 0u) ? 7u : 0u) +
                                              /*
                                               * The key sets PUT KEY makes. Four more, the counters'
                                               * objects of the domains tests/test_sd_load.c and
                                               * tests/test_sd_install.c make on this image (a domain
                                               * with Authorized Management and up to three more).
                                               */
                                              (((image_options & TEST_IMAGE_SD_CMD) != 0u) ? 10u : 0u) +
                                              /* The Data Store's parts and the key records STORE DATA and PUT KEY make. */
                                              (((image_options & TEST_IMAGE_SD_PERSO) != 0u) ? 16u : 0u) +
                                              /* The keys of TS 102 484 v11.2 and their Master SAs. */
                                              (((image_options & TEST_IMAGE_SC484) != 0u) ? 10u : 0u) +
                                              /* The records and pages of access rule applications. */
                                              (((image_options & TEST_IMAGE_ARA) != 0u) ? 20u : 0u) +
                                              /* The GBA object and the MUKs and MSKs of tests/test_mbms.c. */
                                              (((image_options & TEST_IMAGE_MBMS) != 0u) ? 8u : 0u))),
               URDOS_FS_OK);
    if (image_backing != TEST_ON_BUFFER && on_slice()) {
        /* The platform mounts it again after an abort, and compacts it when room runs out. */
        urdos_platform_profile_bind(&card_profile, &ref_fs);
    }
    /* The whole image is one transaction, as a profile is when it is installed. */
    image_txp = urdos_tx_of(&image_tx, &ref_fs);
    CHECK(image_txp->open || urdos_tx_begin(image_txp));
    memset(&tree, 0xFF, sizeof(tree));
    CHECK((image_options & TEST_IMAGE_UNIVERSAL) == 0u || (image_options & (TEST_IMAGE_RFM | TEST_IMAGE_BERTLV)) == 0u);

    tree.mf = directory(URDOS_FILE_MF, 0u, URDOS_NODE_NONE, 0x2F06u, NULL, 0u, PINS_MF, sizeof(PINS_MF));
    /* ICCID 8988201234567890123, SFI 2 given explicitly. */
    tree.iccid = ef(tree.mf, &(ef_spec){ TR, 0x2FE2u, URDOS_SFI_EXPLICIT, 2u, ACT, 0x40u, 0x2F06u, 3u, 10u, 0u, 0u, "98880221436587092 1F3" });
    tree.dir = ef(tree.mf, &(ef_spec){ LF, 0x2F00u, URDOS_SFI_EXPLICIT, 30u, ACT, 0x40u, 0x2F06u, 2u, 0u, 24u, 2u,
                                       "6112 4F0C A0000000871002FF49FF0589 5004 5553494D FFFF"
                                       "6112 4F0C A0000000871004FF49FF0589 5004 4953494D FFFF" });
    /*
     * Access rules of the files at the MF, with DEACTIVATE and ACTIVATE for ADM as TS 102 221 v18.4
     * Tables 13.1, 13.3, 13.4, 13.5 and 13.8 give them. Records 1 and 2: READ always; UPDATE,
     * DEACTIVATE, ACTIVATE with ADM1. 3: READ always, no UPDATE. 4: READ always, UPDATE with PIN 1.
     */
    tree.arr = ef(tree.mf, &(ef_spec){ LF, 0x2F06u, URDOS_SFI_FROM_FID, 0u, ACT, 0x40u, 0x2F06u, 2u, 0u, 32u, 4u,
                                       "8001019000 80011AA40683010A950108 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                       "8001019000 80011AA40683010A950108 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                       "8001019000 800118A40683010A950108 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                       "8001019000 800102A406830101950108 800118A40683010A950108 FFFFFFFFFF" });
    if ((image_options & TEST_IMAGE_UNIVERSAL) != 0u) {
        /* Record 5, the applications' rule in SE 00: record 4 with the universal PIN for PIN 1. */
        static const uint8_t record5[32] = { 0x80, 0x01, 0x01, 0x90, 0x00, 0x80, 0x01, 0x02, 0xA4, 0x06, 0x83, 0x01, 0x11, 0x95, 0x01, 0x08,
                                             0x80, 0x01, 0x18, 0xA4, 0x06, 0x83, 0x01, 0x0A, 0x95, 0x01, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

        CHECK_EQ_U(urdos_fs_resize(&ref_fs, tree.arr, 5u * 32u), URDOS_FS_OK);
        CHECK(urdos_fs_write_record(&ref_fs, tree.arr, 5u, record5));
    }
    /* EF.UMPC, mandatory under the MF (clause 8.1): 60 mA, T_OP 60 s, no increased idle current, no suspension. */
    tree.umpc = ef(tree.mf, &(ef_spec){ TR, 0x2F08u, URDOS_SFI_EXPLICIT, 8u, ACT, 0x40u, 0x2F06u, 2u, 5u, 0u, 0u, "3C3C000000" });
    tree.pl = ef(tree.mf, &(ef_spec){ TR, 0x2F05u, URDOS_SFI_FROM_FID, 0u, ACT, 0x40u, 0x2F06u, 4u, 6u, 0u, 0u, "656E FFFFFFFF" });

    tree.usim = directory(URDOS_FILE_ADF, 0u, tree.mf, 0x2F06u, USIM_NAME, sizeof(USIM_NAME), PINS_ADF, sizeof(PINS_ADF));
    /*
     * Access rules of the USIM. Record 1: READ always, UPDATE with ADM1. 2: READ and UPDATE with PIN 1.
     * 3: READ with PIN 1, UPDATE with PIN 2. 4: READ with PIN 1 or ADM1 (an OR template), UPDATE with
     * PIN 1 and PIN 2 (two conditions side by side). 5: READ never, UPDATE with ADM1. 6: READ always,
     * INCREASE (instruction '32') with PIN 2, DEACTIVATE and ACTIVATE with ADM1. 7: READ and DEACTIVATE
     * always, ACTIVATE not named at all. 8: READ and UPDATE with PIN 2, DEACTIVATE and ACTIVATE with ADM1.
     */
    tree.usim_arr = ef(tree.usim, &(ef_spec){ LF, 0x6F06u, URDOS_SFI_FROM_FID, 0u, ACT, 0x00u, 0x6F06u, 1u, 0u, 40u, 8u,
                                              "8001019000 800102A40683010A950108 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                              "800101A406830101950108 800102A406830101950108 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                              "800101A406830101950108 800102A406830181950108 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                              "800101 A010 A406830101950108 A40683010A950108 800102 A406830101950108 A406830181950108"
                                              "8001019700 800102A40683010A950108 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                              "8001019000 840132A406830181950108 800118A40683010A950108 FFFFFFFFFFFFFFFFFFFFFFFFFF"
                                              "8001019000 8001089000 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                              "800103A406830181950108 800118A40683010A950108 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" });
    if ((image_options & TEST_IMAGE_UNIVERSAL) != 0u) {
        /* Records 9 to 16, SE 00's: the universal PIN where records 1 to 8 name PIN 1 (TS 102 221 v18.4 Annex G.2). */
        uint8_t record[40];
        uint8_t r;
        size_t k;

        CHECK_EQ_U(urdos_fs_resize(&ref_fs, tree.usim_arr, 16u * 40u), URDOS_FS_OK);
        for (r = 1u; r <= 8u; r++) {
            CHECK(urdos_fs_read_record(&ref_fs, tree.usim_arr, r, record));
            for (k = 0u; k + 2u < sizeof(record); k++) {
                if (record[k] == 0x83u && record[k + 1u] == 0x01u && record[k + 2u] == 0x01u) {
                    record[k + 2u] = 0x11u;
                }
            }
            CHECK(urdos_fs_write_record(&ref_fs, tree.usim_arr, (uint8_t)(r + 8u), record));
        }
    }
    /* IMSI 001010123456789. */
    if ((image_options & TEST_IMAGE_SUCI) != 0u && test_image_suci_shape == TEST_SUCI_NAI_USIM) {
        tree.imsi = URDOS_NODE_NONE;
    } else if ((image_options & TEST_IMAGE_SUCI) != 0u && test_image_suci_shape == TEST_SUCI_IMSI_SHORT) {
        tree.imsi = ef(tree.usim, &(ef_spec){ TR, 0x6F07u, URDOS_SFI_EXPLICIT, 7u, ACT, 0x00u, 0x6F06u, 2u, 8u, 0u, 0u, "0809101010325476" });
    } else {
        tree.imsi = ef(tree.usim, &(ef_spec){ TR, 0x6F07u, URDOS_SFI_EXPLICIT, 7u, ACT, 0x00u, 0x6F06u, 2u, 9u, 0u, 0u, "080910101032547698" });
    }
    /* EF_LF_1 of TS 102 230-2 v17.5 clause 4.5.2.2.3, with its suggested content. */
    tree.lf = ef(tree.usim, &(ef_spec){ LF, 0x6F0Bu, URDOS_SFI_FROM_FID, 0u, ACT, 0x00u, 0x6F06u, 2u, 0u, 20u, 4u,
                                        "A0A1A2B0B1B2A0A1A2A0A1A2FFA0A1A2A3A4A5A6"
                                        "B0B1B2A0A1A2A0A1A2B0B1B2FFB0B1B2B3B4B5B6"
                                        "B0B1B2A0A1A2B0B1B2A0A1A2FFC0C1C2C3C4C5C6"
                                        "A0A1A2B0B1B2B0B1B2B0B1B2FFD0D1D2D3D4D5D6" });
    tree.cyclic = ef(tree.usim, &(ef_spec){ CY, 0x6F0Cu, URDOS_SFI_NONE, 0u, ACT, 0x80u, 0x6F06u, 2u, 0u, 4u, 3u, "01010101 02020202 03030303" });
    tree.fdn = ef(tree.usim, &(ef_spec){ LF, 0x6F3Bu, URDOS_SFI_FROM_FID, 0u, ACT, 0x00u, 0x6F06u, 3u, 0u, 5u, 2u, "1111111111 2222222222" });
    tree.never = ef(tree.usim, &(ef_spec){ TR, 0x6F2Fu, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 5u, 2u, 0u, 0u, "5EC2" });
    /* The five low bits of '6FE0' are no SFI. */
    tree.no_sfi = ef(tree.usim, &(ef_spec){ TR, 0x6FE0u, URDOS_SFI_FROM_FID, 0u, ACT, 0x00u, 0x6F06u, 2u, 2u, 0u, 0u, "CAFE" });
    tree.deactivated = ef(tree.usim, &(ef_spec){ TR, 0x6F1Eu, URDOS_SFI_NONE, 0u, URDOS_LCS_DEACTIVATED, 0x00u, 0x6F06u, 2u, 2u, 0u, 0u, "D0D1" });
    tree.deactivated_readable = ef(tree.usim, &(ef_spec){ TR, 0x6F1Du, URDOS_SFI_NONE, 0u, URDOS_LCS_DEACTIVATED, 0x40u, 0x6F06u, 2u, 2u, 0u, 0u, "E0E1" });
    tree.big = ef(tree.usim, &(ef_spec){ TR, 0x6F20u, URDOS_SFI_EXPLICIT, 1u, ACT, 0x00u, 0x6F06u, 2u, 300u, 0u, 0u, NULL });
    for (i = 0u; i < sizeof(big); i++) {
        big[i] = (uint8_t)i;
    }
    CHECK(urdos_fs_write(&ref_fs, tree.big, 0u, big, sizeof(big)));
    /* EF_SFI of TS 102 230-2 v17.5 clause 6.9.1.7.2, reached by SFI '16'. */
    tree.sfi_file = ef(tree.usim, &(ef_spec){ LF, 0x6F4Fu, URDOS_SFI_EXPLICIT, 0x16u, ACT, 0x00u, 0x6F06u, 2u, 0u, 8u, 2u,
                                              "21F2FF5445535400 FFFFFFFFFFFFFF00" });
    tree.gsm_access = directory(URDOS_FILE_DF, 0x5F3Bu, tree.usim, 0x6F06u, NULL, 0u, PINS_ADF, sizeof(PINS_ADF));
    tree.kc = ef(tree.gsm_access, &(ef_spec){ TR, 0x4F20u, URDOS_SFI_EXPLICIT, 1u, ACT, 0x00u, 0x6F06u, 2u, 9u, 0u, 0u, "FFFFFFFFFFFFFFFF07" });
    tree.df_other = directory(URDOS_FILE_DF, 0x5F3Cu, tree.usim, 0x6F06u, NULL, 0u, PINS_ADF, sizeof(PINS_ADF));
    tree.other_ef = ef(tree.df_other, &(ef_spec){ TR, 0x4F21u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 4u, 1u, 0u, 0u, "77" });

    /* A counter as EF ACM is one: cyclic, three bytes, increased with PIN 2. And a file anyone can deactivate and nobody activate. */
    /* Every record '00 00 01': the initial condition of TS 102 230-2 v17.5 clause 6.9.1.8.2. */
    tree.counter = ef(tree.usim, &(ef_spec){ CY, 0x6F39u, URDOS_SFI_EXPLICIT, 9u, ACT, 0x00u, 0x6F06u, 6u, 0u, 3u, 3u, "000001 000001 000001" });
    /*
     * A linear fixed EF behind a PIN that is enabled, with DEACTIVATE and ACTIVATE for ADM1 and
     * no reading while deactivated: EF_LINEARFIXED of clauses 6.9.1.14 and 6.9.1.15, with the
     * content clause 6.6.8.8 gives the first record of EF.CCP2.
     */
    tree.protected_lf = ef(tree.usim, &(ef_spec){ LF, 0x6F4Eu, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 8u, 0u, 15u, 2u,
                                                  "101112131415161718191A1B1C1D1E 202122232425262728292A2B2C2D2E" });
    /*
     * The files of TS 102 230-2 v17.5 clauses 6.9.1.3 to 6.9.1.6, with the READ and UPDATE
     * conditions of clause 4.5.2.2: the PIN for both (record 2 of the USIM's EF.ARR), for EF_CYCLIC
     * UPDATE with PIN 2 (record 3). INCREASE, DEACTIVATE and ACTIVATE, which no procedure of those clauses uses, are
     * not named. EF_TRANS_1 at the identifier clause 4.5.2.2.2 suggests, with the content of
     * clause 6.9.1.3.2 and SFI '05' (the ISIM example of clause 6.9.1.3.1; SFI '0B' of the USIM
     * example is EF_LF_1's here). A linear fixed EF of four records of 15 bytes with the content of
     * clause 6.9.1.5.2 and SFI '04' from its identifier ('16' of the EF_CCP2 example is EF_SFI's of
     * clause 6.9.1.7 here). EF_CYCLIC at the identifier of clause 4.5.2.2.5 with its content, the
     * fourth record '00 00 04'.
     */
    tree.ef_trans_1 = ef(tree.usim, &(ef_spec){ TR, 0x6F0Au, URDOS_SFI_EXPLICIT, 0x05u, ACT, 0x00u, 0x6F06u, 2u, 11u, 0u, 0u,
                                                "A1A2A3A4A5A6A7A8A90000" });
    tree.ef_linearfixed = ef(tree.usim, &(ef_spec){ LF, 0x6F04u, URDOS_SFI_FROM_FID, 0u, ACT, 0x00u, 0x6F06u, 2u, 0u, 15u, 4u,
                                                    "101112131415161718191A1B1C1D1E 202122232425262728292A2B2C2D2E"
                                                    "E0E1E2E3E4E5E6E7E8E9EAEBECEDEE F0F1F2F3F4F5F6F7F8F9FAFBFCFDFE" });
    tree.ef_cyclic = ef(tree.usim, &(ef_spec){ CY, 0x6F0Du, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 3u, 0u, 3u, 4u,
                                               "000001 000002 000003 000004" });
    tree.one_way = ef(tree.usim, &(ef_spec){ TR, 0x6F3Au, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 7u, 2u, 0u, 0u, "0102" });
    tree.ber_tlv = tree.ber_tlv_info = tree.ber_tlv_admin = URDOS_NODE_NONE;
    if ((image_options & TEST_IMAGE_BERTLV) != 0u) {
        static uint8_t initial[TEST_BERTLV_INITIAL];

        tree.ber_tlv = ef(tree.usim, &(ef_spec){ BT, 0x6FF1u, URDOS_SFI_EXPLICIT, 0x1Cu, ACT, 0x00u, 0x6F06u, 2u, TEST_BERTLV_RESERVED, 0u, 0u, NULL });
        test_bertlv_initial(initial);
        CHECK(urdos_fs_write(&ref_fs, tree.ber_tlv, 0u, initial, sizeof(initial)));
        CHECK_EQ_U(urdos_bertlv_body_check(&ref_fs, tree.ber_tlv), URDOS_BERTLV_OK);
        tree.ber_tlv_info = ef(tree.usim, &(ef_spec){ BT, 0x6FF2u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 2u, 64u, 0u, 0u, NULL });
        tree.ber_tlv_admin = ef(tree.usim, &(ef_spec){ BT, 0x6FF3u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 8u, 64u, 0u, 0u, NULL });
    }
    /* EF UST: services 27 (GSM access) and 38 (GSM security context) available, no other. */
    if ((image_options & TEST_IMAGE_SUCI) == 0u && (image_options & TEST_IMAGE_MBMS) != 0u) {
        /* And services 68 (GBA) and 69 (MBMS security), byte 9 b4 and b5, with their
         * files 'FF' (TS 31.102 v19.5 clauses 4.2.79, 4.2.80, 4.2.81, 4.2.83). */
        static const struct {
            uint8_t kind;
            uint16_t fid;
            uint16_t size;
            uint8_t record_length;
            uint8_t record_count;
        } MBMS_FILES[] = { { TR, 0x6FD6u, 50u, 0u, 0u }, { LF, 0x6FDAu, 0u, 64u, 3u }, { LF, 0x6FD7u, 0u, 20u, 2u }, { LF, 0x6FD8u, 0u, 40u, 2u } };
        static uint8_t ff[192];

        tree.ust = ef(tree.usim, &(ef_spec){ TR, 0x6F38u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 9u, 0u, 0u, "0000000420 000000 18" });
        memset(ff, 0xFF, sizeof(ff));
        for (i = 0u; i < sizeof(MBMS_FILES) / sizeof(MBMS_FILES[0]); i++) {
            urdos_node made = ef(tree.usim, &(ef_spec){ MBMS_FILES[i].kind, MBMS_FILES[i].fid, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u,
                                                        MBMS_FILES[i].size, MBMS_FILES[i].record_length, MBMS_FILES[i].record_count, NULL });
            uint32_t bytes = (MBMS_FILES[i].size != 0u) ? MBMS_FILES[i].size : (uint32_t)MBMS_FILES[i].record_length * MBMS_FILES[i].record_count;

            CHECK(urdos_fs_write(&ref_fs, made, 0u, ff, bytes));
        }
    } else if ((image_options & TEST_IMAGE_SUCI) == 0u) {
        tree.ust = ef(tree.usim, &(ef_spec){ TR, 0x6F38u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 5u, 0u, 0u, "0000000420" });
    } else {
        /* And services 124 and 125 (byte 16, b4 and b5): the USIM calculates the concealed identity. */
        tree.ust = ef(tree.usim, &(ef_spec){ TR, 0x6F38u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 19u, 0u, 0u,
                                             "0000000420 00000000000000000000 18 00 00 00" });
        test_suci_shape shape = test_image_suci_shape;

        tree.ad = tree.df_5gs = tree.routing = tree.supi_nai = tree.df_saip = tree.suci_info = URDOS_NODE_NONE;
        if (shape == TEST_SUCI_AD_SHORT) {
            tree.ad = ef(tree.usim, &(ef_spec){ TR, 0x6FADu, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 3u, 0u, 0u, "000000" });
        } else if (shape == TEST_SUCI_AD_RECORDS) {
            tree.ad = ef(tree.usim, &(ef_spec){ LF, 0x6FADu, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 0u, 4u, 1u, "00000002" });
        } else if (shape == TEST_SUCI_NAI_USIM) {
            tree.ad = ef(tree.usim, &(ef_spec){ TR, 0x6FADu, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 4u, 0u, 0u, "00000000" });
        } else if (shape != TEST_SUCI_NO_AD) {
            tree.ad = ef(tree.usim, &(ef_spec){ TR, 0x6FADu, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 4u, 0u, 0u, "00000002" });
        }
        if (shape != TEST_SUCI_NO_5GS) {
            tree.df_5gs = directory(URDOS_FILE_DF, 0x5FC0u, tree.usim, 0x6F06u, NULL, 0u, PINS_ADF, sizeof(PINS_ADF));
            if (shape == TEST_SUCI_ROUTING_RECORDS) {
                tree.routing = ef(tree.df_5gs, &(ef_spec){ LF, 0x4F0Au, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 0u, 4u, 1u, "F0FFFFFF" });
            } else if (shape == TEST_SUCI_ROUTING_SHORT) {
                tree.routing = ef(tree.df_5gs, &(ef_spec){ TR, 0x4F0Au, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 1u, 0u, 0u, "F0" });
            } else if (shape != TEST_SUCI_NO_ROUTING) {
                tree.routing = ef(tree.df_5gs, &(ef_spec){ TR, 0x4F0Au, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 4u, 0u, 0u, test_image_routing });
            }
            tree.supi_nai = ef(tree.df_5gs, &(ef_spec){ TR, 0x4F09u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 260u, 0u, 0u, test_image_supi_nai });
        }
        if (shape != TEST_SUCI_NO_SAIP) {
            tree.df_saip = directory(URDOS_FILE_DF, 0x5FD0u, tree.usim, 0x6F06u, NULL, 0u, PINS_ADF, sizeof(PINS_ADF));
            if (shape == TEST_SUCI_INFO_RECORDS) {
                tree.suci_info = ef(tree.df_saip, &(ef_spec){ LF, 0x4F01u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 3u, 0u, 4u, 1u, "A0020000" });
            } else if (shape != TEST_SUCI_NO_INFO) {
                /* A file of 1,400 octets for a content longer than 320 (the hybrid scheme's key). */
                tree.suci_info = ef(tree.df_saip, &(ef_spec){ TR, 0x4F01u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 3u,
                                                              (strlen(test_image_suci_info) > 640u) ? 1400u : 320u, 0u, 0u,
                                                              test_image_suci_info });
            }
        }
    }

    tree.isim = directory(URDOS_FILE_ADF, 0u, tree.mf, 0x2F06u, (image_options & TEST_IMAGE_FOREIGN_APPLICATION) ? FOREIGN_NAME : ISIM_NAME,
                          sizeof(ISIM_NAME), PINS_ADF, sizeof(PINS_ADF));
    tree.isim_ef = ef(tree.isim, &(ef_spec){ TR, 0x6F02u, URDOS_SFI_FROM_FID, 0u, ACT, 0x00u, 0x2F06u, 2u, 4u, 0u, 0u, "49534D31" });

    tree.telecom = directory(URDOS_FILE_DF, 0x7F10u, tree.mf, 0x2F06u, NULL, 0u, PINS_MF, sizeof(PINS_MF));
    /* Record 1: READ always. 2: READ with PIN 1, UPDATE with PIN 2, of which DF.TELECOM has none. */
    tree.telecom_arr = ef(tree.telecom, &(ef_spec){ LF, 0x6F06u, URDOS_SFI_FROM_FID, 0u, ACT, 0x40u, 0x2F06u, 2u, 0u, 24u, 2u,
                                                    "8001019000 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                                    "800101A406830101950108 800102A406830181950108 FFFF" });
    /*
     * Files one channel holds alone (clause 8.8): an EF of the USIM with an SFI and the rule of
     * the counter, a directory there with an EF, and further down a second name of the first.
     */
    tree.alone = ef(tree.usim, &(ef_spec){ TR, 0x6F3Cu, URDOS_SFI_EXPLICIT, 0x0Au, ACT, 0x00u, 0x6F06u, 6u, 4u, 0u, 0u, "A10E0001" });
    tree.df_alone = directory(URDOS_FILE_DF, 0x5F3Du, tree.usim, 0x6F06u, NULL, 0u, PINS_ADF, sizeof(PINS_ADF));
    tree.alone_ef = ef(tree.df_alone, &(ef_spec){ LF, 0x4F22u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 0u, 4u, 2u, "0A0B0C0D 1A1B1C1D" });
    tree.phonebook = directory(URDOS_FILE_DF, 0x5F3Au, tree.telecom, 0x2F06u, NULL, 0u, PINS_MF, sizeof(PINS_MF));
    tree.pbr = ef(tree.phonebook, &(ef_spec){ LF, 0x4F30u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 0u, 8u, 2u, "A806C0044F3A0000 FFFFFFFFFFFFFFFF" });
    /* The FDN of the USIM seen from DF.TELECOM: its own identifier and access rule, the same content. */
    memset(&link, 0, sizeof(link));
    link.kind = LF;
    link.shareable = false;
    link.fid = 0x6F3Bu;
    link.parent = tree.telecom;
    link.sfi_mode = URDOS_SFI_NONE;
    link.lcs = ACT;
    link.arr_fid = 0x6F06u;
    link.arr_record = 2u;
    link.link = tree.fdn;
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &link, &tree.telecom_fdn_link), URDOS_FS_OK);
    link.kind = TR;
    link.fid = 0x6F3Du;
    link.link = tree.alone;
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &link, &tree.telecom_alone_link), URDOS_FS_OK);
    /*
     * EF_ICI of the USIM, the cyclic EF of TS 102 230-2 v17.5 clause 6.6.3.2.4: '6F80', SFI '14',
     * records of 28 bytes, READ and UPDATE with PIN 1, update activity high (TS 31.102 v19.5
     * clause 4.2.33). Four records, numbered as clause 4.5.2.2.5 suggests for EF_CYCLIC.
     */
    tree.ici = ef(tree.usim, &(ef_spec){ CY, 0x6F80u, URDOS_SFI_EXPLICIT, 0x14u, ACT, 0x80u, 0x6F06u, 2u, 0u, 28u, 4u,
                                         "000001FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                         "000002FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                         "000003FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                         "000004FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" });
    /*
     * Files of the ISIM that its own EF.ARR protects (the ISIM's EF_IMPI names '2F06', which the
     * search of clause 9.2.7 does not find from there). Record 1: READ with PIN 1, UPDATE,
     * DEACTIVATE and ACTIVATE with ADM1, the conditions TS 31.103 v19 clauses 4.2.3 and 4.2.4
     * give EF_DOMAIN and EF_IMPU. EF_DOMAIN: '6F03', SFI '05', the name "ims.example.test" in
     * tag '80', the transparent EF of the ISIM for TS 102 230-2 v17.5 clause 6.6.3.2.2. EF_IMPU:
     * '6F04', SFI from the identifier, with the four records of clause 6.6.3.2.3.2.
     */
    tree.isim_arr = ef(tree.isim, &(ef_spec){ LF, 0x6F06u, URDOS_SFI_FROM_FID, 0u, ACT, 0x00u, 0x6F06u, 1u, 0u, 24u, 1u,
                                              "800101A406830101950108 80011AA40683010A950108 FFFF" });
    tree.domain = ef(tree.isim, &(ef_spec){ TR, 0x6F03u, URDOS_SFI_EXPLICIT, 5u, ACT, 0x00u, 0x6F06u, 1u, 18u, 0u, 0u,
                                            "8010 696D732E6578616D706C652E74657374" });
    if ((image_options & TEST_IMAGE_SUCI) != 0u && test_image_suci_shape == TEST_SUCI_TWIN_IN_ISIM) {
        /* What a USIM computes its identity from, in an application that is none: a service table, an IMSI, EF.AD, the two directories. */
        urdos_node five_g;
        urdos_node saip;

        (void)ef(tree.isim, &(ef_spec){ TR, 0x6F38u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 18u, 0u, 0u,
                                        "0000000420 00000000000000000000 18 00 00" });
        (void)ef(tree.isim, &(ef_spec){ TR, 0x6F07u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 9u, 0u, 0u, "080910101032547698" });
        (void)ef(tree.isim, &(ef_spec){ TR, 0x6FADu, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 4u, 0u, 0u, "00000002" });
        five_g = directory(URDOS_FILE_DF, 0x5FC0u, tree.isim, 0x6F06u, NULL, 0u, PINS_ADF, sizeof(PINS_ADF));
        (void)ef(five_g, &(ef_spec){ TR, 0x4F0Au, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 4u, 0u, 0u, "F0FFFFFF" });
        saip = directory(URDOS_FILE_DF, 0x5FD0u, tree.isim, 0x6F06u, NULL, 0u, PINS_ADF, sizeof(PINS_ADF));
        (void)ef(saip, &(ef_spec){ TR, 0x4F01u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 8u, 0u, 0u, "A0020000FFFFFFFF" });
    }
    tree.impu = ef(tree.isim, &(ef_spec){ LF, 0x6F04u, URDOS_SFI_FROM_FID, 0u, ACT, 0x00u, 0x6F06u, 1u, 0u, 10u, 4u,
                                          "A0A1A2B0B1B2A0A1A2A0 B0B1B2A0A1A2A0A1A2B0 B0B1B2A0A1A2B0B1B2A0 A0A1A2B0B1B2B0B1B2B0" });
    /*
     * EF_LINEARFIXED of TS 102 230-2 v17.5 clause 6.7.6 in the place of EF.FDN: four records of
     * 14 bytes (X+14, as clause 4.5.2.3.1 gives EF.FDN), the first ten bytes of each as clause
     * 6.7.6.2 has them and 'FF' after; READ with PIN 1 and UPDATE with PIN 2, the rule of the FDN.
     */
    tree.key_lf = ef(tree.usim, &(ef_spec){ LF, 0x6F44u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 3u, 0u, 14u, 4u,
                                            "A0A1A2B0B1B2A0A1A2A0 FFFFFFFF B0B1B2A0A1A2A0A1A2B0 FFFFFFFF"
                                            "B0B1B2A0A1A2B0B1B2A0 FFFFFFFF A0A1A2B0B1B2B0B1B2B0 FFFFFFFF" });

    /*
     * PIN 1 is disabled, as in the GSMA test profile; both ADM codes and the USIM's PIN 2 are enabled.
     * ADM2 may be neither changed nor disabled, and names no UNBLOCK PIN although one with its number exists.
     */
    secret(URDOS_SECRET_PUK, 0x01u, tree.mf, 0u, 10u, 0u, "3131313131313131");
    secret(URDOS_SECRET_PIN, 0x01u, tree.mf,
           (uint8_t)(URDOS_PIN_CHANGE_ALLOWED | URDOS_PIN_STATE_CHANGE_ALLOWED | (((image_options & TEST_IMAGE_UNIVERSAL) != 0u) ? URDOS_PIN_ENABLED : 0u)),
           3u, 0x01u, "30303030FFFFFFFF");
    if ((image_options & TEST_IMAGE_UNIVERSAL) != 0u) {
        secret(URDOS_SECRET_PUK, 0x02u, tree.mf, 0u, 10u, 0u, TEST_UNIVERSAL_PUK);
        secret(URDOS_SECRET_PIN, URDOS_KEY_REF_UNIVERSAL_PIN, tree.mf, URDOS_PIN_ENABLED | URDOS_PIN_CHANGE_ALLOWED | URDOS_PIN_STATE_CHANGE_ALLOWED,
               3u, 0x02u, TEST_UNIVERSAL_PIN);
    }
    secret(URDOS_SECRET_PIN, 0x0Au, tree.mf, URDOS_PIN_ENABLED | URDOS_PIN_CHANGE_ALLOWED, 10u, 0u, "3535353535353535");
    secret(URDOS_SECRET_PUK, 0x0Bu, tree.mf, 0u, 10u, 0u, "3737373737373737");
    secret(URDOS_SECRET_PIN, 0x0Bu, tree.mf, URDOS_PIN_ENABLED, 10u, 0u, "3636363636363636");
    secret(URDOS_SECRET_PUK, 0x81u, tree.usim, 0u, 10u, 0u, "3232323232323232");
    secret(URDOS_SECRET_PIN, 0x81u, tree.usim, URDOS_PIN_ENABLED | URDOS_PIN_CHANGE_ALLOWED, 3u, 0x81u, "39393939FFFFFFFF");
    secret(URDOS_SECRET_PIN, 0x81u, tree.isim, URDOS_PIN_CHANGE_ALLOWED, 3u, 0u, "38383838FFFFFFFF");

    /* The seed of the card's random numbers. */
    if ((image_options & TEST_IMAGE_NO_SEED) == 0u) {
        urdos_object_info info = { URDOS_OBJECT_SEED, 0u, 0u, 0u, URDOS_RANDOM_SEED_LEN };
        uint8_t seed[URDOS_RANDOM_SEED_LEN];

        info.owner = tree.mf;
        CHECK_EQ_U(hex_bytes(test_image_seed, seed, sizeof(seed)), sizeof(seed));
        /* The seed is the card's: on a platform the platform's, else under the MF. */
        if (on_slice()) {
            CHECK_EQ_U(urdos_platform_seed_put(&card_platform, seed), URDOS_PLATFORM_OK);
        } else {
            CHECK_EQ_U(urdos_fs_object_create(&ref_fs, &info, seed), URDOS_FS_OK);
        }
    }

    /* The store's receivers of secured packets: the MNO-SD, its key sets, two RFM instances. */
    if ((image_options & TEST_IMAGE_RFM) != 0u) {
        /*
         * EF.RMA (TS 102 222 v17.1 clause 7.2), its records as TS 103 481 v16.6 numbers them: 1 DISPLAY TEXT, 2 REFRESH
         * (file change notification of EF PL), 3 PLAY TONE; each a BER length and the proactive command's objects.
         */
        (void)ef(tree.telecom, &(ef_spec){ LF, 0x6F53u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 0u, 32u, 3u,
                                           "0E 8103012180 82028102 8D03044869 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                           "10 8103010101 82028182 9205013F002F05 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                           "0C 8103012000 82028103 8E0101 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" });
        /*
         * DFTEST '7F4A' and its EFTARU '6F03' (TS 103 481 v16.6 Annex B.1.1 and B.1.3: 120 octets of 'FF', READ and UPDATE
         * always), with an EF.ARR of their own (B.1.1.2 allows it in DFTEST): record 1 READ, UPDATE, DEACTIVATE, ACTIVATE
         * and DELETE FILE always ('5B'), and RESIZE FILE always (an AM_DO '84' naming 'D4'), as B.1.1.2 has it.
         */
        {
            /*
             * DFTEST's own rule (Annex B.1.1.1: "CREATE FILE ALWAYS"): a fifth record of the MF's EF.ARR, where a DF looks
             * for its rule, with CREATE FILE of a DF and of an EF and DELETE FILE (self) always ('46'), and RESIZE FILE.
             */
            static const uint8_t record5[32] = { 0x80, 0x01, 0x46, 0x90, 0x00, 0x84, 0x01, 0xD4, 0x90, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                                 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
            urdos_file_spec dfspec;
            urdos_node dftest;

            CHECK_EQ_U(urdos_fs_resize(&ref_fs, tree.arr, 5u * 32u), URDOS_FS_OK);
            CHECK(urdos_fs_write_record(&ref_fs, tree.arr, 5u, record5));
            memset(&dfspec, 0, sizeof(dfspec));
            dfspec.kind = URDOS_FILE_DF;
            dfspec.fid = 0x7F4Au;
            dfspec.parent = tree.mf;
            dfspec.shareable = true;
            dfspec.lcs = URDOS_LCS_ACTIVATED;
            dfspec.arr_fid = 0x2F06u;
            dfspec.arr_record = 5u;
            dfspec.pin_refs = PINS_MF;
            dfspec.pin_ref_count = sizeof(PINS_MF);
            dfspec.link = URDOS_NODE_NONE;
            CHECK_EQ_U(urdos_fs_create(&ref_fs, &dfspec, &dftest), URDOS_FS_OK);

            /*
             * Records 2 and 3 for the files of B.1.2 and B.1.5: READ never (nothing grants it), the rest always; and READ and
             * UPDATE by PIN 1 (key reference '01'), ACTIVATE and DEACTIVATE always. Record 4 for EFCY4R4b (B.1.8): READ,
             * UPDATE, DEACTIVATE and ACTIVATE always ('1B'), and INCREASE always (an AM_DO '84' naming '32'; TS 102 221
             * v18.4 clause 11.1.8: "can only be used if this EF has an INCREASE access condition assigned").
             */
            (void)ef(dftest, &(ef_spec){ LF, 0x6F06u, URDOS_SFI_FROM_FID, 0u, ACT, 0x40u, 0x2F06u, 2u, 0u, 32u, 4u,
                                         "80015B9000 8401D49000 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                         "80011A9000 8401D49000 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                         "800103 A406830101950108 8001189000 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                         "80011B9000 8401329000 FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" });
            (void)ef(dftest, &(ef_spec){ TR, 0x6F03u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 120u, 0u, 0u,
                                         "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                         "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" });
            /*
             * The other files of Annex B.1 of TS 103 481 v16.6 in DFTEST. EFTNR '6F02' (B.1.2), READ never. EFTPRU '6FFA'
             * (B.1.5; its suggestion '6F06' is the EF.ARR's here, and '6F05' is taken by a test), READ and UPDATE by PIN 1. EFLF4R4b '6FFC' (B.1.6) and
             * EFCY4R4b '6FFD' (B.1.8), four records of four octets, the same test contents, everything always (EFCY4R4b by record 4, with INCREASE). EFBER-TLV
             * '6FFB' (B.1.7; its suggestion '6F09' is EFCREATED's in the tests; the annex calls it a 120-octet EF and gives
             * its size as 10), always, with no object in it.
             */
            (void)ef(dftest, &(ef_spec){ TR, 0x6F02u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 2u, 3u, 0u, 0u, "555555" });
            (void)ef(dftest, &(ef_spec){ TR, 0x6FFAu, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 3u, 120u, 0u, 0u,
                                         "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                         "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" });
            (void)ef(dftest, &(ef_spec){ LF, 0x6FFCu, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 0u, 4u, 4u,
                                         "A0A1A2B0 B0B1B2A0 B0B1B2A0 A0A1A2B0" });
            (void)ef(dftest, &(ef_spec){ BT, 0x6FFBu, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 1u, 64u, 0u, 0u, NULL });
            (void)ef(dftest, &(ef_spec){ CY, 0x6FFDu, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 4u, 0u, 4u, 4u,
                                         "A0A1A2B0 B0B1B2A0 B0B1B2A0 A0A1A2B0" });
        }
        /*
         * DFTESTB '7F4B' under the USIM, ADF_1 here, and its EFTARUB '6F04' (TS 103 481 v16.6 Annex B.2: CREATE FILE
         * always on the DF; 120 octets of 'FF'). Their rules are records of the ADF's EF.ARR (B.2.1.2: "within DFTESTB or
         * within the ADF"): record 9 the DF's (CREATE FILE of a DF and of an EF, DELETE FILE (self), RESIZE FILE always),
         * record 10 the one EFCREATED names (READ, UPDATE, ACTIVATE, DEACTIVATE, DELETE FILE and RESIZE FILE always).
         */
        {
            uint8_t record[40];
            urdos_file_spec dfspec;
            urdos_node dftestb;

            CHECK_EQ_U(urdos_fs_resize(&ref_fs, tree.usim_arr, 10u * 40u), URDOS_FS_OK);
            memset(record, 0xFF, sizeof(record));
            memcpy(record, (const uint8_t[]){ 0x80, 0x01, 0x46, 0x90, 0x00, 0x84, 0x01, 0xD4, 0x90, 0x00 }, 10u);
            CHECK(urdos_fs_write_record(&ref_fs, tree.usim_arr, 9u, record));
            memcpy(record, (const uint8_t[]){ 0x80, 0x01, 0x5B, 0x90, 0x00, 0x84, 0x01, 0xD4, 0x90, 0x00 }, 10u);
            CHECK(urdos_fs_write_record(&ref_fs, tree.usim_arr, 10u, record));
            memset(&dfspec, 0, sizeof(dfspec));
            dfspec.kind = URDOS_FILE_DF;
            dfspec.fid = 0x7F4Bu;
            dfspec.parent = tree.usim;
            dfspec.shareable = true;
            dfspec.lcs = URDOS_LCS_ACTIVATED;
            dfspec.arr_fid = 0x6F06u;
            dfspec.arr_record = 9u;
            dfspec.pin_refs = PINS_ADF;
            dfspec.pin_ref_count = sizeof(PINS_ADF);
            dfspec.link = URDOS_NODE_NONE;
            CHECK_EQ_U(urdos_fs_create(&ref_fs, &dfspec, &dftestb), URDOS_FS_OK);
            (void)ef(dftestb, &(ef_spec){ TR, 0x6F04u, URDOS_SFI_NONE, 0u, ACT, 0x00u, 0x6F06u, 10u, 120u, 0u, 0u,
                                          "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                                          "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" });
        }
        urdos_sd sd;
        urdos_sd_key key;
        urdos_rfm rfm;
        static const uint8_t mno[] = { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00 };
        uint8_t id;

        memset(&sd, 0, sizeof(sd));
        sd.aid_len = sizeof(mno);
        memcpy(sd.aid, mno, sizeof(mno));
        sd.privileges[0] = 0x82u;
        sd.privileges[1] = 0xDCu;
        sd.life_cycle = 0x0Fu;
        CHECK_EQ_U(urdos_sd_create(&ref_fs, 0u, &sd), URDOS_FS_OK);
        memset(&key, 0, sizeof(key));
        key.len = 16u;
        key.mac_len = 8u;
        for (id = 1u; id <= 2u; id++) {
            CHECK_EQ_U(hex_bytes((id == 1u) ? TEST_RFM_KIC : TEST_RFM_KID, key.data, sizeof(key.data)), 16u);
            key.type = 0x88u;
            CHECK_EQ_U(urdos_sd_key_put(&ref_fs, 0u, 2u, id, &key, NULL), URDOS_FS_OK);
            /*
             * The DES key set '01' this image had is not made. The store takes a triple
             * DES key at the secured packets' versions, and still none at SCP03's.
             */
            key.type = 0x80u;
            CHECK_EQ_U(urdos_sd_key_put(&ref_fs, 0u, 0x31u, id, &key, NULL), URDOS_FS_ERR_PARAMETER);
        }
        memset(&rfm, 0, sizeof(rfm));
        rfm.aid_len = 9u;
        memcpy(rfm.aid, (const uint8_t[]){ 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0x00, 0x01 }, 9u);
        rfm.tar_count = 1u;
        memcpy(rfm.tars[0], (const uint8_t[]){ 0xB0, 0x01, 0x20 }, 3u);
        rfm.msl = 0x02u;
        rfm.uicc_access.len = 1u;
        rfm.uicc_admin.len = 1u;
        CHECK_EQ_U(urdos_rfm_create(&ref_fs, 0u, &rfm), URDOS_FS_OK);
        rfm.aid[8] = 0x02u;
        rfm.tars[0][2] = 0x40u;
        rfm.adf_aid_len = sizeof(USIM_NAME);
        memcpy(rfm.adf_aid, USIM_NAME, sizeof(USIM_NAME));
        rfm.adf_access.len = 1u;
        rfm.adf_admin.len = 1u;
        CHECK_EQ_U(urdos_rfm_create(&ref_fs, 1u, &rfm), URDOS_FS_OK);
        if ((image_options & TEST_IMAGE_DOMAINS) != 0u) {
            static const char *const scp03[3] = { TEST_SCP03_ENC, TEST_SCP03_MAC, TEST_SCP03_DEK };
            static const uint8_t states[3] = { 0x07u, 0x8Fu, 0x03u };
            uint8_t at;

            key.type = 0x88u;
            for (id = 1u; id <= 3u; id++) {
                CHECK_EQ_U(hex_bytes(scp03[id - 1u], key.data, sizeof(key.data)), 16u);
                CHECK_EQ_U(urdos_sd_key_put(&ref_fs, 0u, 0x30u, id, &key, NULL), URDOS_FS_OK);
            }
            for (at = 1u; at <= 3u; at++) {
                sd.aid[7] = at;
                sd.privileges[0] = 0x80u;
                sd.privileges[1] = 0x00u;
                sd.life_cycle = states[at - 1u];
                CHECK_EQ_U(urdos_sd_create(&ref_fs, at, &sd), URDOS_FS_OK);
            }
        }
        /* The Key-DEK of key set '02' and a key set of the first supplementary domain. */
        if ((image_options & TEST_IMAGE_SD_CMD) != 0u) {
            static const char *const ssd[3] = { TEST_SSD_SCP03_ENC, TEST_SSD_SCP03_MAC, TEST_SSD_SCP03_DEK };

            memset(&key, 0, sizeof(key));
            key.type = 0x88u;
            key.len = 32u;
            CHECK_EQ_U(hex_bytes(TEST_SD_DEK, key.data, sizeof(key.data)), 32u);
            CHECK_EQ_U(urdos_sd_key_put(&ref_fs, 0u, 2u, 3u, &key, NULL), URDOS_FS_OK);
            key.len = 16u;
            for (id = 1u; id <= 3u; id++) {
                CHECK_EQ_U(hex_bytes(ssd[id - 1u], key.data, sizeof(key.data)), 16u);
                CHECK_EQ_U(urdos_sd_key_put(&ref_fs, 1u, 0x30u, id, &key, NULL), URDOS_FS_OK);
            }
        }
    }

    /* The USIM test algorithm in both applications: RES of 16 bytes in the USIM, of 8 in the ISIM. */
    if ((image_options & TEST_IMAGE_NO_KEYS) == 0u) {
        uint8_t usim = ((image_options & TEST_IMAGE_TUAK) != 0u) ? TEST_AKA_TUAK : ((image_options & TEST_IMAGE_MILENAGE) != 0u) ? TEST_AKA_MILENAGE : TEST_AKA_TEST;
        uint8_t isim = TEST_AKA_TEST;

        if ((image_options & TEST_IMAGE_AKA_LAYOUT) != 0u) {
            usim = test_image_aka.usim;
            isim = test_image_aka.isim;
        }
        /* The application with the key first: "The source of the mapping shall be provided before it can be referenced". */
        if (usim == TEST_AKA_MAPPED) {
            own_parameters(tree.isim, isim, false);
            CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.usim, test_image_aka.mapping_options, tree.isim, test_image_aka.mapping_rules,
                                                test_image_aka.mapping_array), URDOS_FS_OK);
        } else {
            own_parameters(tree.usim, usim, true);
            if (isim == TEST_AKA_MAPPED) {
                CHECK_EQ_U(urdos_aka_create_mapping(&ref_fs, tree.isim, test_image_aka.mapping_options, tree.usim, test_image_aka.mapping_rules,
                                                    test_image_aka.mapping_array), URDOS_FS_OK);
            } else {
                own_parameters(tree.isim, isim, false);
            }
        }
    }
    CHECK(urdos_tx_commit(image_txp));
}

/*
 * The card on what the image or the power cycle left. With a slice backing it is on a platform, an eUICC, and mounts
 * its file system itself, as a port's start does; the profile the image builder had open is closed for that.
 */
/*
 * Row A4: the features of a build that claims TS 102 484's secure channel (TB3 b4, design/coverage.tsv
 * C8 and D5). MANAGE SECURE CHANNEL and TRANSACT DATA are the card's only with it (core/src/card.c); the images with the
 * secure channel's keys (TEST_IMAGE_SC484) start with these, every other one with the build's.
 */
static urdos_features secure_channel_features;
static bool card_secure_channel;

const urdos_features *test_features_secure_channel(void)
{
    secure_channel_features = urdos_build_features;
    secure_channel_features.secure_channel = true;
    return &secure_channel_features;
}

/*
 * The RAM of the optional applications, given as a port gives it, after urdos_card_init, in a build with
 * each option (meson scws_local, usat_interpreter, ecat; urdos/features.h); a build without one gives none.
 */
#if URDOS_HAS_SCWS_LOCAL
static urdos_scws_local test_scws_local_place;
#endif
#if URDOS_HAS_USAT_INTERPRETER
static urdos_ui_octets test_ui_place;
#endif
#if URDOS_HAS_ECAT
static urdos_ecat test_ecat_place;
#endif

void test_card_attach_applications(urdos_card *c)
{
#if URDOS_HAS_SCWS_LOCAL
    urdos_scws_local_attach(c, &test_scws_local_place);
#endif
#if URDOS_HAS_USAT_INTERPRETER
    urdos_ui_attach(c, &test_ui_place);
#endif
#if URDOS_HAS_ECAT
    urdos_ecat_attach(c, &test_ecat_place);
#endif
    (void)c;
}

static bool card_starts(void)
{
    bool files;

    urdos_card_init(&card, card_secure_channel ? test_features_secure_channel() : &urdos_build_features, &ref_fs);
    test_card_attach_applications(&card);
    if (test_card_platform() != NULL) {
        urdos_platform_profile_close(&card_profile);
    }
    files = urdos_card_set_platform(&card, test_card_platform(), &card_profile, profile_table, SLICE_UNITS);
    urdos_card_power_on(&card);
    return files;
}

bool test_stored_seed(uint8_t seed[URDOS_RANDOM_SEED_LEN])
{
    if (test_card_platform() != NULL) {
        return urdos_platform_seed_get(test_card_platform(), seed);
    }
    return urdos_fs_object_read(&ref_fs, urdos_fs_object_find(&ref_fs, URDOS_OBJECT_SEED, tree.mf), seed, URDOS_RANDOM_SEED_LEN);
}

void fresh_on(test_backing backing, unsigned options)
{
    test_slice_pages_left = TEST_SLICE_PAGES_ALL;
    image_backing = backing;
    image_options = options;
    test_image_build();
    image_options = 0u;
    card_secure_channel = (options & TEST_IMAGE_SC484) != 0u;
    card_starts();
}

void fresh_with(unsigned options)
{
    fresh_on(TEST_ON_BUFFER, options);
}

void test_work_begins(void)
{
    CHECK(urdos_tx_begin(urdos_card_tx(&card)));
}

void test_work_ends(void)
{
    CHECK(urdos_tx_commit(urdos_card_tx(&card)));
}

bool power_cycle(void)
{
    urdos_card_power_off(&card);
    if (image_backing != TEST_ON_BUFFER) {
        flash_model_power_on(&card_flash);
        if (urdos_store_mount(&card_store, &card_flash.api, card_map, card_logical()) != URDOS_STORE_OK) {
            return false;
        }
        if (on_slice() ? !platform_open(false) : (urdos_fs_mount(&ref_fs, urdos_store_storage(&card_store)) != URDOS_FS_OK)) {
            return false;
        }
        card_flash.ops = 0u;
        if (test_start_cut != 0u) {
            card_flash.cut_at = test_start_cut;
            card_flash.style = test_start_style;
            test_start_cut = 0u;
        }
    }
    {
        bool files = card_starts();

        test_start_ops = card_flash.ops;
        return files;
    }
}

unsigned long test_start_cut;
cut_style test_start_style;
unsigned long test_start_ops;

void fresh(void)
{
    fresh_with(0u);
}

/* ---- Table 10.16 ---- */

static const struct {
    const char *command;
    const char *words;
} BY_COMMAND[] = {
#define ROW(command, words) { #command, words },
    URDOS_SW_BY_COMMAND(ROW)
    URDOS_SW_BY_COMMAND_TS102222(ROW)
#undef ROW
};

/*
 * 3GPP TS 31.102 v19.5 clause 7.3.2: the status words of AUTHENTICATE in a USIM, "in addition to
 * the ones defined in TS 31.101".
 */
static const char AUTHENTICATE_3GPP[] =
    "9000 91XX 9862 9864 9865 9866 9867 6200 62F1 62F3 63F1 6400 6500 6581 67XX 6800 6881 6882 6982 6984 6985 6A81 6A86 6A88 "
    "6B00 6E00 6FXX";

/*
 * 3GPP TS 31.103 v19 clause 7.1.3.2 (page 51): the status words of AUTHENTICATE in an ISIM, the 26 rows marked
 * '*' of its 39 ("67 XX" and "6F XX" except SW2 '00'). No '98 65', '98 66' or '98 67': those are the USIM's (TS
 * 31.102 v19.5 clause 7.3.1). An ISIM's answer has to be in this list; Table 10.16's column does not widen it.
 */
const char AUTHENTICATE_ISIM[] = "9000 91XX 9862 9864 6200 62F1 62F3 63F1 6400 6500 6581 6700 67XX 6800 6881 6882 6982 6984 6985 6A81 6A86 6A88 "
                                 "6B00 6E00 6F00 6FXX";

/*
 * 3GPP TS 31.104 v19.0.0 clause 7.1.3.2 (page 17): the status words of AUTHENTICATE in an HPSIM, the
 * 25 rows marked '*' of its 38, in the page's order ("67 XX" and "6F XX" except SW2 '00'). No '98 64'
 * to '98 67'. An HPSIM's answer has to be in this list (tests/hpsim_tables.py holds it to the page).
 */
const char AUTHENTICATE_HPSIM[] = "9000 91XX 9862 6200 62F1 62F3 63F1 6400 6500 6581 6700 67XX 6800 6881 6882 6982 6984 6985 6A81 6A86 "
                                  "6A88 6B00 6E00 6F00 6FXX";

/*
 * 3GPP TS 31.102 v19.5 clause 7.3.2: the status words of GET IDENTITY in a USIM. Fewer than the
 * column of Table 10.16 has ('69 00' and '69 89' are not among them), so an answer has to be in both.
 */
static const char GET_IDENTITY_3GPP[] = "9000 91XX 6200 6400 6500 6581 6700 67XX 6800 6881 6882 6982 6985 6A81 6A86 6A88 6B00 6E00 6F00 6FXX";

static bool word_matches(const char *word, unsigned sw)
{
    char text[5];
    int i;

    snprintf(text, sizeof(text), "%04X", sw & 0xFFFFu);
    for (i = 0; i < 4; i++) {
        if (word[i] != 'X' && word[i] != text[i]) {
            return false;
        }
    }
    return true;
}

static bool in_words(const char *words, unsigned sw)
{
    const char *at;

    for (at = words; *at != '\0'; at += (at[4] == ' ') ? 5 : 4) {
        if (word_matches(at, sw)) {
            return true;
        }
    }
    return false;
}

bool table_10_16_allows(const char *command, unsigned sw)
{
    size_t i;

    for (i = 0u; i < sizeof(BY_COMMAND) / sizeof(BY_COMMAND[0]); i++) {
        const char *at;

        if (strcmp(BY_COMMAND[i].command, command) != 0) {
            continue;
        }
        for (at = BY_COMMAND[i].words; *at != '\0'; at += (at[4] == ' ') ? 5 : 4) {
            if (word_matches(at, sw)) {
                return true;
            }
        }
        return false;
    }
    /* A command without a column: nothing to hold it against. */
    return true;
}

static const struct {
    urdos_cmd_id id;
    const char *name;
} NAMES[] = {
#define NAME(name, ins, klass) { URDOS_CMD_##name, #name },
    URDOS_INS_TABLE(NAME)
    URDOS_INS_TABLE_TS102222(NAME)
    URDOS_INS_TABLE_GP(NAME)
#undef NAME
};

const char *command_name(uint8_t cla, uint8_t ins)
{
    urdos_cla decoded = urdos_cla_decode(cla);
    size_t i;

    for (i = 0u; i < sizeof(NAMES) / sizeof(NAMES[0]); i++) {
        const urdos_ins_row *row = &urdos_ins_rows[NAMES[i].id];
        bool pair = (row->ins_class == URDOS_INS_CLASS_INTERINDUSTRY && decoded.group == URDOS_CLA_GROUP_INTERINDUSTRY) ||
                    (row->ins_class == URDOS_INS_CLASS_PROPRIETARY && decoded.group == URDOS_CLA_GROUP_PROPRIETARY) ||
                    (row->ins_class == URDOS_INS_CLASS_80 && cla == 0x80u);

        if (row->ins == ins && pair) {
            /* Both instruction codes of AUTHENTICATE share its column. */
            return (NAMES[i].id == URDOS_CMD_AUTHENTICATE_ODD) ? "AUTHENTICATE" : NAMES[i].name;
        }
    }
    return NULL;
}

/*
 * Whether a command is a security domain's, whose status words are GlobalPlatform's and in no column of Table
 * 10.16: a command of the GlobalPlatform classes on a channel where a domain of the profile is selected, unless
 * it is one the card's runtime answers there (core/src/card.c: STATUS by its P1, the toolkit's commands).
 */
static bool domain_command(const uint8_t *apdu, size_t len)
{
    urdos_cla cla;
    const urdos_selection *sel;

    if (len < 4u) {
        return false;
    }
    cla = urdos_cla_decode(apdu[0]);
    if (cla.group != URDOS_CLA_GROUP_PROPRIETARY || !urdos_channel_is_open(&card, cla.channel)) {
        return false;
    }
    sel = (cla.channel == card.channel) ? &card.sel : &card.channels[cla.channel];
    if (sel->application != URDOS_APPLICATION_SD) {
        return false;
    }
    if (!cla.secure_messaging && apdu[0] == 0x80u && (apdu[1] == 0x10u || apdu[1] == 0xC2u || apdu[1] == 0x12u || apdu[1] == 0x14u)) {
        return false;
    }
    return !(apdu[1] == 0xF2u && !cla.secure_messaging && apdu[2] <= 0x02u);
}

/*
 * A command of the proprietary class to an ARA selected on its channel (core/src/ara.c urdos_ara_route).
 * Its answers are held to the ARA's own tables instead of Table 10.16: GET DATA to GPD_SPE_013 v1.1.0.10
 * Table 4-6 (page 40), STORE DATA sent directly to Table 5-15 (page 63), whose '69 82' it answers.
 */
static bool ara_command(const uint8_t *apdu, size_t len)
{
    urdos_cla cla;
    const urdos_selection *sel;

    if (len < 4u) {
        return false;
    }
    cla = urdos_cla_decode(apdu[0]);
    if (cla.group != URDOS_CLA_GROUP_PROPRIETARY || cla.secure_messaging || !urdos_channel_is_open(&card, cla.channel)) {
        return false;
    }
    sel = (cla.channel == card.channel) ? &card.sel : &card.channels[cla.channel];
    return sel->application == URDOS_APPLICATION_ARA;
}

static bool ara_allows(uint8_t ins, unsigned sw)
{
    static const unsigned GET_DATA[] = { 0x9000u, 0x6581u, 0x6700u, 0x6984u, 0x6985u, 0x6A80u, 0x6A86u, 0x6A88u, 0x6D00u, 0x6E00u };
    size_t i;

    if ((sw & 0xFF00u) == 0x6100u || (sw & 0xFF00u) == 0x6C00u || sw == 0x6D00u) {
        return true;
    }
    if (ins == 0xE2u) {
        return sw == 0x6982u;
    }
    for (i = 0u; ins == 0xCAu && i < sizeof(GET_DATA) / sizeof(GET_DATA[0]); i++) {
        if (GET_DATA[i] == sw) {
            return true;
        }
    }
    return false;
}

/*
 * A command of the GlobalPlatform class to the selected SEMS Application answers from its own tables (GP
 * Amendment I v1.2 Tables 6-4, 6-8 and 6-15; Table 7-1 for what a secured SEMS command returns; '6999'
 * of clause 4.7.1.2) and from GPCS v2.4 Table 11-10, the general error conditions, not from Table 10.16.
 */
static bool sems_command(const uint8_t *apdu, size_t len)
{
    urdos_cla cla;
    const urdos_selection *sel;

    if (len < 4u) {
        return false;
    }
    cla = urdos_cla_decode(apdu[0]);
    if (cla.group != URDOS_CLA_GROUP_PROPRIETARY || cla.secure_messaging || !urdos_channel_is_open(&card, cla.channel)) {
        return false;
    }
    sel = (cla.channel == card.channel) ? &card.sel : &card.channels[cla.channel];
    return sel->application == URDOS_APPLICATION_SEMS;
}

static bool sems_allows(uint8_t ins, unsigned sw)
{
    static const unsigned GENERAL[] = { 0x9000u, 0x6400u, 0x6700u, 0x6881u, 0x6982u, 0x6985u, 0x6A86u, 0x6D00u, 0x6E00u };
    static const unsigned SCRIPT[] = { 0x6320u, 0x6987u, 0x6A80u, 0x6F12u, 0x6310u, 0x6A88u, 0x6999u,
                                       /* Table 7-4, SEMS_SELECT "Application not present on the SE". */
                                       0x6A82u };
    size_t i;

    if ((sw & 0xFF00u) == 0x6100u || (sw & 0xFF00u) == 0x6C00u) {
        return true;
    }
    for (i = 0u; i < sizeof(GENERAL) / sizeof(GENERAL[0]); i++) {
        if (GENERAL[i] == sw) {
            return true;
        }
    }
    for (i = 0u; ins == 0xA0u && i < sizeof(SCRIPT) / sizeof(SCRIPT[0]); i++) {
        if (SCRIPT[i] == sw) {
            return true;
        }
    }
    return (ins == 0xCAu && sw == 0x6A88u) || (ins == 0xE2u && sw == 0x6A80u);
}

/* The application active on the command's channel is an ISIM (TS 101 220 v19 Table E.1, application code '1004'). */
static bool isim_on_channel(uint8_t cla_byte)
{
    urdos_cla cla = urdos_cla_decode(cla_byte);
    const urdos_selection *sel;

    if (cla.channel >= URDOS_CHANNELS_MAX || card.fs == NULL) {
        return false;
    }
    sel = (cla.channel == card.channel) ? &card.sel : &card.channels[cla.channel];
    return sel->adf != URDOS_NODE_NONE && urdos_naa_of(card.fs, sel->adf) == URDOS_NAA_ISIM;
}

/* The application active on the command's channel is an HPSIM (application code '100A', TS 31.104 v19.0.0 clause 5.1.1.1). */
static bool hpsim_on_channel(uint8_t cla_byte)
{
    urdos_cla cla = urdos_cla_decode(cla_byte);
    const urdos_selection *sel;

    if (cla.channel >= URDOS_CHANNELS_MAX || card.fs == NULL) {
        return false;
    }
    sel = (cla.channel == card.channel) ? &card.sel : &card.channels[cla.channel];
    return sel->adf != URDOS_NODE_NONE && urdos_naa_of(card.fs, sel->adf) == URDOS_NAA_HPSIM;
}

unsigned run(const uint8_t *apdu, size_t len)
{
    unsigned sw;
    const char *name;
    bool domain = domain_command(apdu, len);
    bool ara = ara_command(apdu, len);
    bool sems = sems_command(apdu, len);
    uint32_t plain = urdos_mask_plain();

    out_len = urdos_card_apdu(&card, apdu, len, out, sizeof(out));
    /* A424: with masking on, no command runs a long-term AES key plain (urdos/mask.h urdos_mask_plain). */
    if (urdos_mask_plain() != plain) {
        URDOS_TEST_FAIL("FAILED A424: a command %02X %02X ran a long-term key without masks while masking was on\n", len > 0u ? apdu[0] : 0u,
                        len > 1u ? apdu[1] : 0u);
    }
    if (out_len < 2u) {
        return 0u;
    }
    sw = ((unsigned)out[out_len - 2u] << 8) | out[out_len - 1u];
    /*
     * Every answer is held against Table 10.16. '61 XX' and '6C XX' are procedure bytes and have no
     * row; '6D 00' answers an instruction the card does not know and has no row either.
     */
    name = (len >= 2u && !domain && !ara && !sems) ? command_name(apdu[0], apdu[1]) : NULL;
    if (sems && !sems_allows(apdu[1], sw)) {
        URDOS_TEST_FAIL("FAILED GP Amendment I v1.2 chapter 6: the SEMS Application answered %02X with %04X, which its tables do not have\n", apdu[1], sw);
    }
    if (ara && !ara_allows(apdu[1], sw)) {
        URDOS_TEST_FAIL("FAILED SEAC Tables 4-6 and 5-15: the ARA answered %02X with %04X, which its table does not have\n", apdu[1], sw);
    }
    if (name != NULL && strcmp(name, "AUTHENTICATE") == 0 && isim_on_channel(apdu[0])) {
        if ((sw & 0xFF00u) != 0x6100u && (sw & 0xFF00u) != 0x6C00u && sw != 0x6D00u && !in_words(AUTHENTICATE_ISIM, sw)) {
            URDOS_TEST_FAIL("FAILED TS 31.103 clause 7.1.3.2: the ISIM's AUTHENTICATE answered %04X, which its column does not have\n", sw);
        }
    } else if (name != NULL && strcmp(name, "AUTHENTICATE") == 0 && hpsim_on_channel(apdu[0])) {
        if ((sw & 0xFF00u) != 0x6100u && (sw & 0xFF00u) != 0x6C00u && sw != 0x6D00u && !in_words(AUTHENTICATE_HPSIM, sw)) {
            URDOS_TEST_FAIL("FAILED TS 31.104 clause 7.1.3.2: the HPSIM's AUTHENTICATE answered %04X, which its column does not have\n", sw);
        }
    } else if (name != NULL && (sw & 0xFF00u) != 0x6100u && (sw & 0xFF00u) != 0x6C00u && sw != 0x6D00u && !table_10_16_allows(name, sw) &&
               !(strcmp(name, "AUTHENTICATE") == 0 && in_words(AUTHENTICATE_3GPP, sw))) {
        URDOS_TEST_FAIL("FAILED Table 10.16: %s answered %04X, which its column does not have\n", name, sw);
    }
    if (name != NULL && strcmp(name, "GET_IDENTITY") == 0 && (sw & 0xFF00u) != 0x6100u && (sw & 0xFF00u) != 0x6C00u && sw != 0x6D00u &&
        !in_words(GET_IDENTITY_3GPP, sw)) {
        URDOS_TEST_FAIL("FAILED TS 31.102 clause 7.3.2: GET IDENTITY answered %04X, which its column does not have\n", sw);
    }
    urdos_test_checks++;
    return sw;
}

unsigned run_on(uint8_t channel, const char *hex)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t n = hex_bytes(hex, apdu, sizeof(apdu));

    if (channel < 4u) {
        apdu[0] = (uint8_t)(apdu[0] | channel);
    } else {
        /* Table 10.4a: '0100 xxxx' for the class '0X', '1100 xxxx' for '8X'; the number minus four. */
        apdu[0] = (uint8_t)(((apdu[0] & 0x80u) != 0u ? 0xC0u : 0x40u) | (uint8_t)(channel - 4u));
    }
    return run(apdu, n);
}

unsigned run_hex(const char *hex)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t n = hex_bytes(hex, apdu, sizeof(apdu));

    return run(apdu, n);
}

static unsigned hex_digit(char c)
{
    return (c >= 'A') ? (unsigned)(c - 'A' + 10) : (unsigned)(c - '0');
}

void test_profile_with(char *text, size_t cap, unsigned byte, unsigned mask, unsigned value)
{
    static const char digits[] = "0123456789ABCDEF";
    size_t at = 15u + 2u * (byte - 1u);
    unsigned now;

    snprintf(text, cap, "%s", TEST_MAXIMAL_PROFILE);
    now = (hex_digit(text[at]) << 4) | hex_digit(text[at + 1u]);
    now = (now & ~mask) | (value & mask);
    text[at] = digits[(now >> 4) & 0x0Fu];
    text[at + 1u] = digits[now & 0x0Fu];
}

unsigned test_os_events_handled(unsigned sw)
{
    static const uint8_t head[] = { 0x81, 0x03 };
    static const uint8_t to_terminal[] = { 0x82, 0x02, 0x81, 0x82, 0x99 };
    static const uint8_t performed[] = { 0x80, 0x14, 0x00, 0x00, 0x0C, 0x81, 0x03, 0x01, 0x05, 0x00, 0x82, 0x02, 0x82, 0x81, 0x83, 0x01, 0x00 };
    uint8_t apdu[sizeof(performed)];
    char fetch[32];
    const urdos_proactive *p = &card.proactive;

    /* The runtime's own SET UP EVENT LIST (D0 len 81 03 nn 05 00 82 02 81 82 99 ...), the one command the card issues first. */
    if ((sw & 0xFF00u) != 0x9100u || p->state != (uint8_t)URDOS_PROACTIVE_PENDING || p->owner != URDOS_OWNER_RUNTIME || p->len < 15u ||
        (sw & 0xFFu) != p->len || p->command[0] != 0xD0u || memcmp(&p->command[2], head, sizeof(head)) != 0 || p->command[5] != 0x05u ||
        memcmp(&p->command[7], to_terminal, sizeof(to_terminal)) != 0) {
        return sw;
    }
    snprintf(fetch, sizeof(fetch), "80 12 00 00 %02X", (unsigned)p->len);
    if (run_hex(fetch) != 0x9000u) {
        return 0x6F00u;
    }
    memcpy(apdu, performed, sizeof(performed));
    apdu[7] = p->number;
    return run(apdu, sizeof(apdu));
}

unsigned run_profile(const char *hex)
{
    return test_os_events_handled(run_hex(hex));
}

bool data_is(const char *hex)
{
    uint8_t expected[URDOS_RESPONSE_MAX];
    size_t n = hex_bytes(hex, expected, sizeof(expected));

    if (out_len < 2u || out_len - 2u != n || memcmp(out, expected, n) != 0) {
        size_t i;

        printf("  response data:");
        for (i = 0u; i + 2u < out_len; i++) {
            printf(" %02X", out[i]);
        }
        printf("\n  expected:      %s\n", hex);
        return false;
    }
    return true;
}
