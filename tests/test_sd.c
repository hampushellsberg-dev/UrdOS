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
 * UrdOS tests: the store's security domains, key sets and RFM instances (core/src/sd.c), and the two tables behind them.
 *
 * GP Card Specification v2.4 Table 11-16 and TS 102 226 v19 clause 8.2.1.3.2.5.1 come to this file a second time through
 * tests/ota_rows.inc, which tools/ota_tables.py writes from the library's pages: the card's own tables (urdos/sd.h) are
 * held to them row by row, and every value through the functions that read them. The objects' layouts are pinned octet
 * by octet: the card and the workstation path share sd.c, so their comparison cannot see a layout that moved.
 */
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "ota_rows.inc"
#include "urdos/ota_counter.h"
#include "urdos/sd.h"

static uint8_t memory[16384];
/* The writes the memory took, for a refusal that has to come before any. */
static unsigned long memory_writes;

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
    memory_writes++;
    return true;
}

static const urdos_storage plain = { NULL, sizeof(memory), memory_read, memory_write, NULL, NULL, NULL, NULL, NULL };

static urdos_fs fs;

static void fresh(void)
{
    memset(memory, 0, sizeof(memory));
    CHECK_EQ_U(urdos_fs_format(&fs, &plain, 4u, 2u, 32u), URDOS_FS_OK);
    {
        urdos_file_spec mf;
        urdos_node made = URDOS_NODE_NONE;

        memset(&mf, 0, sizeof(mf));
        mf.kind = URDOS_FILE_MF;
        mf.parent = URDOS_NODE_NONE;
        mf.lcs = URDOS_LCS_ACTIVATED;
        mf.arr_fid = 0x2F06u;
        mf.arr_record = 1u;
        mf.link = URDOS_NODE_NONE;
        CHECK_EQ_U(urdos_fs_create(&fs, &mf, &made), URDOS_FS_OK);
    }
}

/* The octets of an object as the store holds them. */
static bool raw_object(uint8_t kind, uint8_t variant, uint8_t *out, uint16_t size)
{
    urdos_object object = urdos_fs_object_find_variant(&fs, kind, urdos_fs_mf(&fs), variant);
    urdos_object_info info;

    return object != URDOS_OBJECT_NONE && urdos_fs_object_info(&fs, object, &info) && info.size == size && urdos_fs_object_read(&fs, object, out, size);
}

/* ---- the tables, against the library's ---- */

typedef struct {
    unsigned first;
    unsigned last;
    const char *text;
    const char *support;
    const char *length;
} library_row;

static void test_key_types(void)
{
#define LIBRARY(first, last, meaning) { first, last, meaning, NULL, NULL },
    static const library_row library[] = { OTA_KEY_TYPE_ROWS(LIBRARY) };
#undef LIBRARY
#define CARD(first, last, name, use) { first, last, use },
    static const struct {
        unsigned first;
        unsigned last;
        urdos_key_type_use use;
    } card[] = { URDOS_GP_KEY_TYPE_TABLE(CARD) };
#undef CARD
    size_t i;
    unsigned value;

    /* Table 11-16: 38 rows, the card's in the same order and ranges. */
    CHECK_EQ_U(sizeof(library) / sizeof(library[0]), 38u);
    CHECK_EQ_U(sizeof(card) / sizeof(card[0]), sizeof(library) / sizeof(library[0]));
    for (i = 0u; i < sizeof(card) / sizeof(card[0]) && i < sizeof(library) / sizeof(library[0]); i++) {
        CHECK_EQ_U(card[i].first, library[i].first);
        CHECK_EQ_U(card[i].last, library[i].last);
        /*
         * Taken: AES, RSA ('A0' to 'A8'), the ECC public and private keys and their
         * reference ('B0', 'B1', 'F0'), the TLS PSK ('85', at SCP81's versions alone),
         * DES ('80', triple DES alone, at the versions urdos_sd_des_key_allowed
         * names); SM2, SM4, the curve parameters and the others refused (urdos/sd.h).
         */
        if (card[i].use == URDOS_KEY_TYPE_USED) {
            CHECK(strncmp(library[i].text, "AES", 3u) == 0 || strncmp(library[i].text, "RSA", 3u) == 0 ||
                  strncmp(library[i].text, "DES - mode (ECB/CBC) implicitly known", 37u) == 0 ||
                  strncmp(library[i].text, "ECC public key", 14u) == 0 || strncmp(library[i].text, "ECC private key", 15u) == 0 ||
                  strncmp(library[i].text, "ECC key parameters reference", 28u) == 0 ||
                  strncmp(library[i].text, "Pre-Shared Key for Transport Layer Security", 43u) == 0);
        } else {
            CHECK_EQ_U(card[i].use, URDOS_KEY_TYPE_REFUSED);
        }
    }
    for (value = 0u; value <= 0xFFu; value++) {
        bool used = value == 0x88u || value == 0x80u || value == 0x85u || (value >= 0xA0u && value <= 0xA8u) || value == 0xB0u || value == 0xB1u || value == 0xF0u;
        urdos_key_type_use expected = used ? URDOS_KEY_TYPE_USED : URDOS_KEY_TYPE_REFUSED;

        CHECK_EQ_U(urdos_gp_key_type_use((uint8_t)value), expected);
    }
}

static void test_access_domains(void)
{
#define LIBRARY(first, last, name, support, length) { first, last, name, support, length },
    static const library_row library[] = { OTA_ACCESS_DOMAIN_ROWS(LIBRARY) };
#undef LIBRARY
#define CARD(first, last, name, data_len, taken) { first, last, data_len, taken },
    static const struct {
        unsigned first;
        unsigned last;
        unsigned data_len;
        bool taken;
    } card[] = { URDOS_ACCESS_DOMAIN_TABLE(CARD) };
#undef CARD
    size_t i;
    unsigned parameter;
    unsigned len;

    /* Clause 8.2.1.3.2.5.1: 6 rows; the card takes the three that are mandatory, with the length of their data. */
    CHECK_EQ_U(sizeof(library) / sizeof(library[0]), 6u);
    CHECK_EQ_U(sizeof(card) / sizeof(card[0]), sizeof(library) / sizeof(library[0]));
    for (i = 0u; i < sizeof(card) / sizeof(card[0]) && i < sizeof(library) / sizeof(library[0]); i++) {
        bool mandatory = strcmp(library[i].support, "Mandatory") == 0;

        CHECK_EQ_U(card[i].first, library[i].first);
        CHECK_EQ_U(card[i].last, library[i].last);
        CHECK(card[i].taken == mandatory);
        if (mandatory) {
            CHECK_EQ_U(card[i].data_len, (unsigned)strtoul(library[i].length, NULL, 10));
        }
    }
    /* Every parameter with no data up to more than the longest has: taken, not taken, or of the wrong length. */
    for (parameter = 0u; parameter <= 0xFFu; parameter++) {
        for (len = 0u; len <= URDOS_ACCESS_DOMAIN_MAX + 1u; len++) {
            uint8_t value[URDOS_ACCESS_DOMAIN_MAX + 1u] = { (uint8_t)parameter, 0x01u, 0x02u, 0x03u, 0x04u };
            urdos_access_domain_check expected = URDOS_ACCESS_DOMAIN_MALFORMED;

            if (len != 0u && len <= URDOS_ACCESS_DOMAIN_MAX) {
                for (i = 0u; i < sizeof(library) / sizeof(library[0]); i++) {
                    if (parameter >= library[i].first && parameter <= library[i].last) {
                        bool mandatory = strcmp(library[i].support, "Mandatory") == 0;

                        expected = !mandatory ? URDOS_ACCESS_DOMAIN_NOT_TAKEN
                                   : (len == 1u + (unsigned)strtoul(library[i].length, NULL, 10)) ? URDOS_ACCESS_DOMAIN_TAKEN
                                                                                                  : URDOS_ACCESS_DOMAIN_MALFORMED;
                    }
                }
            }
            CHECK_EQ_U(urdos_access_domain_check_of(value, (uint8_t)len), expected);
        }
    }
}

/* ---- the objects, octet by octet ---- */

static void test_layouts(void)
{
    static const uint8_t sd_octets[URDOS_SD_SIZE] = {
        0x08, 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* AID */
        0x82, 0xDC, 0x00, /* privileges */
        0x0F,             /* life cycle state */
    };
    static const uint8_t rfm_octets[URDOS_RFM_SIZE] = {
        0x09, 0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* AID */
        0x01,                                                                                         /* the domain */
        0x02, 0xB0, 0x01, 0x40, 0xB0, 0x01, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,                 /* two TARs */
        0x02,                                                                                         /* MSL */
        0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x02, 0x11, 0x22, 0x33, 0x01, 0xFF, 0x00, 0x00, 0x00,     /* MF, MF administrative, ADF */
        0x01, 0x00, 0x00, 0x00, 0x00,                                                                 /* ADF administrative */
        0x0C, 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89, 0x00, 0x00, 0x00, 0x00, /* the ADF */
    };
    uint8_t keyset_octets[URDOS_SD_KEYSET_SIZE];
    uint8_t raw[URDOS_SD_KEYSET_SIZE];
    urdos_sd sd;
    urdos_sd_key key;
    urdos_rfm rfm;
    static const uint8_t counter[URDOS_SD_COUNTER] = { 0x00, 0x00, 0x00, 0x01, 0x02 };
    static const uint8_t adf[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
    unsigned i;

    fresh();
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = 8u;
    memcpy(sd.aid, &sd_octets[1], 8u);
    memcpy(sd.privileges, &sd_octets[17], 3u);
    sd.life_cycle = 0x0Fu;
    CHECK_EQ_U(urdos_sd_create(&fs, 0u, &sd), URDOS_FS_OK);
    CHECK(raw_object(URDOS_OBJECT_SD, 0u, raw, URDOS_SD_SIZE) && memcmp(raw, sd_octets, URDOS_SD_SIZE) == 0);

    /*
     * The key set of domain 1, version 2: its counter, then keys '01' to '03', each type,
     * length, MAC length, 32 octets and its attributes, all zeroes for a key given none.
     */
    memset(keyset_octets, 0, sizeof(keyset_octets));
    memcpy(keyset_octets, counter, sizeof(counter));
    keyset_octets[5 + URDOS_SD_KEY_SLOT_SIZE] = 0x88u;
    keyset_octets[5 + URDOS_SD_KEY_SLOT_SIZE + 1] = 0x10u;
    keyset_octets[5 + URDOS_SD_KEY_SLOT_SIZE + 2] = 0x04u;
    for (i = 0u; i < 16u; i++) {
        keyset_octets[5 + URDOS_SD_KEY_SLOT_SIZE + 3 + i] = (uint8_t)(0xA0u + i);
    }
    memset(&key, 0, sizeof(key));
    key.type = 0x88u;
    key.len = 16u;
    key.mac_len = 0x04u;
    for (i = 0u; i < 16u; i++) {
        key.data[i] = (uint8_t)(0xA0u + i);
    }
    CHECK_EQ_U(urdos_sd_key_put(&fs, 1u, 2u, 2u, &key, counter), URDOS_FS_OK);
    CHECK(raw_object(URDOS_OBJECT_KEYSET, 0x12u, raw, URDOS_SD_KEYSET_SIZE) && memcmp(raw, keyset_octets, URDOS_SD_KEYSET_SIZE) == 0);

    memset(&rfm, 0, sizeof(rfm));
    rfm.aid_len = 9u;
    memcpy(rfm.aid, &rfm_octets[1], 9u);
    rfm.sd = 1u;
    rfm.tar_count = 2u;
    memcpy(rfm.tars[0], &rfm_octets[19], 3u);
    memcpy(rfm.tars[1], &rfm_octets[22], 3u);
    rfm.msl = 0x02u;
    rfm.uicc_access.len = 1u;
    rfm.uicc_admin.len = 4u;
    rfm.uicc_admin.value[0] = 0x02u;
    rfm.uicc_admin.value[1] = 0x11u;
    rfm.uicc_admin.value[2] = 0x22u;
    rfm.uicc_admin.value[3] = 0x33u;
    rfm.adf_access.len = 1u;
    rfm.adf_access.value[0] = 0xFFu;
    rfm.adf_admin.len = 1u;
    rfm.adf_aid_len = sizeof(adf);
    memcpy(rfm.adf_aid, adf, sizeof(adf));
    CHECK_EQ_U(urdos_rfm_create(&fs, 3u, &rfm), URDOS_FS_OK);
    CHECK(raw_object(URDOS_OBJECT_RFM, 3u, raw, URDOS_RFM_SIZE) && memcmp(raw, rfm_octets, URDOS_RFM_SIZE) == 0);
}

/* ---- the functions at their edges ---- */

static void test_functions(void)
{
    urdos_sd sd;
    urdos_sd_key key;
    urdos_sd_keyset set;
    urdos_rfm rfm;
    urdos_object_info info;
    uint8_t raw[URDOS_RFM_SIZE];
    uint8_t index = 0xFFu;
    static const uint8_t counter[URDOS_SD_COUNTER] = { 1, 2, 3, 4, 5 };
    static const uint8_t other[URDOS_SD_COUNTER] = { 9, 8, 7, 6, 5 };
    static const uint8_t tar_a[3] = { 0xB0, 0x00, 0x01 };
    static const uint8_t tar_b[3] = { 0xB0, 0x00, 0x02 };
    static const uint8_t tar_c[3] = { 0xB0, 0x00, 0x03 };

    fresh();
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = 5u;
    sd.aid[0] = 0xA0u;
    CHECK_EQ_U(urdos_sd_create(&fs, URDOS_SD_MAX, &sd), URDOS_FS_ERR_PARAMETER);
    sd.aid_len = URDOS_SD_AID_MAX + 1u;
    CHECK_EQ_U(urdos_sd_create(&fs, 0u, &sd), URDOS_FS_ERR_PARAMETER);
    sd.aid_len = 5u;
    CHECK_EQ_U(urdos_sd_create(&fs, 0u, &sd), URDOS_FS_OK);
    CHECK_EQ_U(urdos_sd_create(&fs, 0u, &sd), URDOS_FS_ERR_DUPLICATE_FID);
    sd.aid[4] = 0x01u;
    CHECK_EQ_U(urdos_sd_create(&fs, URDOS_SD_MAX - 1u, &sd), URDOS_FS_OK);
    CHECK(urdos_sd_read(&fs, URDOS_SD_MAX - 1u, &sd) && sd.aid[4] == 0x01u);
    CHECK(!urdos_sd_read(&fs, 1u, &sd));
    CHECK(urdos_sd_by_aid(&fs, sd.aid, 5u, &index) && index == URDOS_SD_MAX - 1u);
    sd.aid[4] = 0x00u;
    CHECK(urdos_sd_by_aid(&fs, sd.aid, 5u, &index) && index == 0u);
    CHECK(!urdos_sd_by_aid(&fs, sd.aid, 6u, &index));
    sd.aid[4] = 0x02u;
    CHECK(!urdos_sd_by_aid(&fs, sd.aid, 5u, &index));

    memset(&key, 0, sizeof(key));
    key.type = 0x88u;
    key.len = 16u;
    key.mac_len = 8u;
    CHECK_EQ_U(urdos_sd_key_put(&fs, URDOS_SD_MAX, 1u, 1u, &key, NULL), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_sd_key_put(&fs, 0u, 0u, 1u, &key, NULL), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_sd_key_put(&fs, 0u, 0x10u, 1u, &key, NULL), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_sd_key_put(&fs, 0u, 1u, 0u, &key, NULL), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_sd_key_put(&fs, 0u, 1u, URDOS_SD_KEYS + 1u, &key, NULL), URDOS_FS_ERR_PARAMETER);
    key.type = 0u;
    CHECK_EQ_U(urdos_sd_key_put(&fs, 0u, 1u, 1u, &key, NULL), URDOS_FS_ERR_PARAMETER);
    key.type = 0x88u;
    key.len = 0u;
    CHECK_EQ_U(urdos_sd_key_put(&fs, 0u, 1u, 1u, &key, NULL), URDOS_FS_ERR_PARAMETER);
    key.len = URDOS_SD_KEY_MAX + 1u;
    CHECK_EQ_U(urdos_sd_key_put(&fs, 0u, 1u, 1u, &key, NULL), URDOS_FS_ERR_PARAMETER);
    CHECK(!urdos_sd_keyset_read(&fs, 0u, 1u, &set));
    /* A set made without a counter has zeros, and a second key joins it; the first identifier again is refused. */
    key.len = 16u;
    key.data[0] = 0x11u;
    CHECK_EQ_U(urdos_sd_key_put(&fs, 0u, 0x0Fu, 1u, &key, NULL), URDOS_FS_OK);
    key.data[0] = 0x33u;
    CHECK_EQ_U(urdos_sd_key_put(&fs, 0u, 0x0Fu, 3u, &key, other), URDOS_FS_OK);
    CHECK_EQ_U(urdos_sd_key_put(&fs, 0u, 0x0Fu, 1u, &key, NULL), URDOS_FS_ERR_DUPLICATE_FID);
    CHECK(urdos_sd_keyset_read(&fs, 0u, 0x0Fu, &set));
    CHECK(set.counter[0] == 0u && set.counter[4] == 0u);
    CHECK(set.keys[0].data[0] == 0x11u && set.keys[1].type == 0u && set.keys[2].data[0] == 0x33u && set.keys[2].len == 16u);
    /* A counter: given when the set is made; written later. */
    CHECK_EQ_U(urdos_sd_key_put(&fs, URDOS_SD_MAX - 1u, 1u, 2u, &key, counter), URDOS_FS_OK);
    CHECK(urdos_sd_keyset_read(&fs, URDOS_SD_MAX - 1u, 1u, &set) && memcmp(set.counter, counter, sizeof(counter)) == 0);
    CHECK(urdos_sd_counter_write(&fs, URDOS_SD_MAX - 1u, 1u, other));
    CHECK(urdos_sd_keyset_read(&fs, URDOS_SD_MAX - 1u, 1u, &set) && memcmp(set.counter, other, sizeof(other)) == 0);
    CHECK(!urdos_sd_counter_write(&fs, 0u, 1u, other));
    /* Domain 16 would be domain 0 in the variant's four bits: refused before it gets there. */
    CHECK_EQ_U(urdos_sd_key_put(&fs, 0u, 1u, 1u, &key, NULL), URDOS_FS_OK);
    CHECK(!urdos_sd_counter_write(&fs, URDOS_SD_MAX, 1u, other));
    CHECK(!urdos_sd_keyset_read(&fs, URDOS_SD_MAX, 1u, &set));
    CHECK(!urdos_sd_counter_write(&fs, 0u, 0u, other));
    CHECK(!urdos_sd_counter_write(&fs, 0u, 0x10u, other));
    CHECK(!urdos_sd_keyset_read(&fs, URDOS_SD_MAX, 1u, &set));
    CHECK(!urdos_sd_keyset_read(&fs, 0u, 0u, &set));
    CHECK(!urdos_sd_keyset_read(&fs, 0u, 0x10u, &set));
    /* The set of domain 0, version 15, is not that of domain 15, version 0, nor of domain 1, version 15. */
    CHECK(!urdos_sd_keyset_read(&fs, 1u, 0x0Fu, &set));

    memset(&rfm, 0, sizeof(rfm));
    rfm.aid_len = 5u;
    rfm.tar_count = 2u;
    memcpy(rfm.tars[0], tar_a, 3u);
    memcpy(rfm.tars[1], tar_b, 3u);
    CHECK_EQ_U(urdos_rfm_create(&fs, URDOS_RFM_MAX, &rfm), URDOS_FS_ERR_PARAMETER);
    rfm.aid_len = URDOS_SD_AID_MAX + 1u;
    CHECK_EQ_U(urdos_rfm_create(&fs, 0u, &rfm), URDOS_FS_ERR_PARAMETER);
    rfm.aid_len = 5u;
    rfm.tar_count = URDOS_RFM_TARS + 1u;
    CHECK_EQ_U(urdos_rfm_create(&fs, 0u, &rfm), URDOS_FS_ERR_PARAMETER);
    rfm.tar_count = 2u;
    rfm.adf_aid_len = URDOS_SD_AID_MAX + 1u;
    CHECK_EQ_U(urdos_rfm_create(&fs, 0u, &rfm), URDOS_FS_ERR_PARAMETER);
    rfm.adf_aid_len = 0u;
    CHECK(!urdos_rfm_by_tar(&fs, tar_b, &index, &rfm));
    CHECK_EQ_U(urdos_rfm_create(&fs, URDOS_RFM_MAX - 1u, &rfm), URDOS_FS_OK);
    CHECK_EQ_U(urdos_rfm_create(&fs, URDOS_RFM_MAX - 1u, &rfm), URDOS_FS_ERR_DUPLICATE_FID);
    CHECK(urdos_rfm_by_tar(&fs, tar_b, &index, &rfm) && index == URDOS_RFM_MAX - 1u);
    CHECK(urdos_rfm_by_tar(&fs, tar_a, &index, &rfm) && index == URDOS_RFM_MAX - 1u);
    CHECK(!urdos_rfm_by_tar(&fs, tar_c, &index, &rfm));
    CHECK(!urdos_rfm_read(&fs, 0u, &rfm));

    /* Objects that do not read as theirs: another size, a length beyond what the layout has room for. */
    fresh();
    memset(raw, 0, sizeof(raw));
    info.kind = URDOS_OBJECT_SD;
    info.variant = 0u;
    info.options = 0u;
    info.owner = urdos_fs_mf(&fs);
    info.size = URDOS_SD_SIZE - 1u;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, raw), URDOS_FS_OK);
    CHECK(!urdos_sd_read(&fs, 0u, &sd));
    info.variant = 3u;
    info.size = URDOS_SD_SIZE + 1u;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, raw), URDOS_FS_OK);
    CHECK(!urdos_sd_read(&fs, 3u, &sd));
    raw[0] = URDOS_SD_AID_MAX + 1u;
    info.variant = 1u;
    info.size = URDOS_SD_SIZE;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, raw), URDOS_FS_OK);
    CHECK(!urdos_sd_read(&fs, 1u, &sd));
    raw[0] = URDOS_SD_AID_MAX;
    info.variant = 2u;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, raw), URDOS_FS_OK);
    CHECK(urdos_sd_read(&fs, 2u, &sd) && sd.aid_len == URDOS_SD_AID_MAX);
    info.kind = URDOS_OBJECT_RFM;
    info.size = URDOS_RFM_SIZE;
    for (unsigned at = 0u; at < 3u; at++) {
        static const uint8_t place[3] = { 0u, 18u, 52u };
        static const uint8_t too_many[3] = { URDOS_SD_AID_MAX + 1u, URDOS_RFM_TARS + 1u, URDOS_SD_AID_MAX + 1u };

        memset(raw, 0, sizeof(raw));
        raw[place[at]] = too_many[at];
        info.variant = (uint8_t)at;
        CHECK_EQ_U(urdos_fs_object_create(&fs, &info, raw), URDOS_FS_OK);
        CHECK(!urdos_rfm_read(&fs, (uint8_t)at, &rfm));
        raw[place[at]]--;
        info.variant = (uint8_t)(at + 8u);
        CHECK_EQ_U(urdos_fs_object_create(&fs, &info, raw), URDOS_FS_OK);
        CHECK(urdos_rfm_read(&fs, (uint8_t)(at + 8u), &rfm));
    }
    /* Access domains and keys with a length beyond their room read as none. */
    memset(raw, 0, sizeof(raw));
    raw[32] = URDOS_ACCESS_DOMAIN_MAX + 1u;
    raw[42] = URDOS_ACCESS_DOMAIN_MAX;
    info.variant = 12u;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, raw), URDOS_FS_OK);
    CHECK(urdos_rfm_read(&fs, 12u, &rfm) && rfm.uicc_access.len == 0u && rfm.adf_access.len == URDOS_ACCESS_DOMAIN_MAX);
    {
        uint8_t keyset[URDOS_SD_KEYSET_SIZE];

        memset(keyset, 0, sizeof(keyset));
        keyset[5 + 1] = URDOS_SD_KEY_MAX + 1u;
        keyset[5 + URDOS_SD_KEY_SLOT_SIZE + 1] = URDOS_SD_KEY_MAX;
        info.kind = URDOS_OBJECT_KEYSET;
        info.variant = 0x01u;
        info.size = URDOS_SD_KEYSET_SIZE;
        CHECK_EQ_U(urdos_fs_object_create(&fs, &info, keyset), URDOS_FS_OK);
        CHECK(urdos_sd_keyset_read(&fs, 0u, 1u, &set) && set.keys[0].len == 0u && set.keys[1].len == URDOS_SD_KEY_MAX);
        info.variant = 0x02u;
        info.size = URDOS_SD_KEYSET_SIZE - 1u;
        CHECK_EQ_U(urdos_fs_object_create(&fs, &info, keyset), URDOS_FS_OK);
        CHECK(!urdos_sd_keyset_read(&fs, 0u, 2u, &set));
    }
    /* Variants are the kinds' own: an SD object is no RFM object of its variant. */
    CHECK(urdos_fs_object_find_variant(&fs, URDOS_OBJECT_SD, urdos_fs_mf(&fs), 12u) == URDOS_OBJECT_NONE);
    CHECK(urdos_fs_object_find_variant(&fs, URDOS_OBJECT_RFM, urdos_fs_mf(&fs), 12u) != URDOS_OBJECT_NONE);
}

/*
 * CIC v2.1 Table 4-1 whole, 9 rows: the versions this card keeps key sets of are SCP80's '01' to '0F' and SCP03's '30' to
 * '3F'; every other row (other protocols, ETSI, SCP11, SCP02, SCP81) and '00' and '70' to 'FF' are none. An SCP03 set
 * is kept apart from the SCP80 set of the same lower four bits, and has its own counter.
 */
/*
 * The Data Store of a domain (GPCS v2.4 clauses 11.1.12 and 11.11.2.3; urdos/sd.h): DGIs and BER-TLV objects in, values
 * out; a value up to its object's first length written over it, a longer one refused; the domain's own objects refused;
 * every DGI or none; what does not read, at every cut.
 */
static void test_data_store(void)
{
    static const uint8_t iin[] = { 0x00, 0x70, 0x08, 0x42, 0x06, 1, 2, 3, 4, 5, 6 };
    static const uint8_t shorter[] = { 0x42, 0x03, 9, 9, 9 };
    static const uint8_t longer[] = { 0x42, 0x07, 1, 2, 3, 4, 5, 6, 7 };
    static const uint8_t two_tags[] = { 0x5F, 0x50, 0x02, 0xAB, 0xCD, 0x66, 0x02, 0x73, 0x00 };
    static const uint8_t long_form[] = { 0x00, 0x70, 0xFF, 0x00, 0x03, 0x45, 0x01, 0x07 };
    static const uint8_t with_refused[] = { 0x00, 0x70, 0x06, 0x45, 0x01, 0x08, 0xD3, 0x01, 0x00 };
    static const uint8_t other_dgi[] = { 0x00, 0x70, 0x03, 0x45, 0x01, 0x09, 0x80, 0x10, 0x00 };
    static const uint8_t three_octet_tag[] = { 0xDF, 0x81, 0x01, 0x01, 0x00 };
    uint8_t out[URDOS_SD_STORE_VALUE_MAX];
    uint8_t cut[sizeof(iin)];
    size_t len = 0u;

    fresh();
    CHECK(!urdos_sd_store_get(&fs, 1u, 0x42u, out, sizeof(out), &len));
    CHECK_EQ_U(urdos_sd_store_dgis(&fs, 1u, iin, sizeof(iin)), URDOS_SD_STORE_OK);
    CHECK(urdos_sd_store_get(&fs, 1u, 0x42u, out, sizeof(out), &len) && len == 6u && out[0] == 1u && out[5] == 6u);
    CHECK(!urdos_sd_store_get(&fs, 0u, 0x42u, out, sizeof(out), &len));
    CHECK(!urdos_sd_store_get(&fs, 1u, 0x42u, out, 5u, &len));
    /* Shorter over it, then as long again; longer than its first length: refused, and the value stays. */
    CHECK_EQ_U(urdos_sd_store_tlvs(&fs, 1u, shorter, sizeof(shorter)), URDOS_SD_STORE_OK);
    CHECK(urdos_sd_store_get(&fs, 1u, 0x42u, out, sizeof(out), &len) && len == 3u && out[0] == 9u);
    CHECK_EQ_U(urdos_sd_store_tlvs(&fs, 1u, longer, sizeof(longer)), URDOS_SD_STORE_FULL);
    CHECK(urdos_sd_store_get(&fs, 1u, 0x42u, out, sizeof(out), &len) && len == 3u);
    CHECK_EQ_U(urdos_sd_store_dgis(&fs, 1u, iin, sizeof(iin)), URDOS_SD_STORE_OK);
    CHECK(urdos_sd_store_get(&fs, 1u, 0x42u, out, sizeof(out), &len) && len == 6u && out[5] == 6u);
    /* A two-octet tag and a constructed one; the long length form of a DGI. */
    CHECK_EQ_U(urdos_sd_store_tlvs(&fs, 1u, two_tags, sizeof(two_tags)), URDOS_SD_STORE_OK);
    CHECK(urdos_sd_store_get(&fs, 1u, 0x5F50u, out, sizeof(out), &len) && len == 2u && out[1] == 0xCDu);
    CHECK(urdos_sd_store_get(&fs, 1u, 0x66u, out, sizeof(out), &len) && len == 2u && out[0] == 0x73u);
    CHECK_EQ_U(urdos_sd_store_dgis(&fs, 1u, long_form, sizeof(long_form)), URDOS_SD_STORE_OK);
    CHECK(urdos_sd_store_get(&fs, 1u, 0x45u, out, sizeof(out), &len) && len == 1u && out[0] == 7u);
    /* Every object or none: a refused object, a DGI that is not '0070', after one that is, write nothing. */
    /* DGIs go through the domain's own STORE DATA, whose '6A80' this answer is (core/src/sd_perso.c). */
    CHECK_EQ_U(urdos_sd_store_dgis(&fs, 1u, with_refused, sizeof(with_refused)), URDOS_SD_STORE_MALFORMED);
    CHECK_EQ_U(urdos_sd_store_dgis(&fs, 1u, other_dgi, sizeof(other_dgi)), URDOS_SD_STORE_NOT_SUPPORTED);
    CHECK(urdos_sd_store_get(&fs, 1u, 0x45u, out, sizeof(out), &len) && len == 1u && out[0] == 7u);
    CHECK_EQ_U(urdos_sd_store_tlvs(&fs, 1u, three_octet_tag, sizeof(three_octet_tag)), URDOS_SD_STORE_NOT_SUPPORTED);
    {
        /* CIC v2.1 page 77 adds 'C0'; the card's own '67', 'A0', 'A1'; '4F' a supplementary domain's is refused there. */
        static const uint16_t refused[] = { 0x00D3u, 0x2F00u, 0xFF21u, 0x00C2u, 0x00C1u, 0x00CFu, 0x00E0u, 0x00E1u, 0x00D5u,
                                            0x00C0u, 0x0067u, 0x00A0u, 0x00A1u, 0x004Fu };
        uint8_t one[4];

        for (size_t i = 0u; i < sizeof(refused) / sizeof(refused[0]); i++) {
            size_t n = 0u;

            /* '2F00' is GET DATA's reference, no BER-TLV tag ('2F' is one octet): it cannot be presented as an object. */
            if (refused[i] > 0xFFu && ((refused[i] >> 8) & 0x1Fu) != 0x1Fu) {
                continue;
            }
            if (refused[i] > 0xFFu) {
                one[n++] = (uint8_t)(refused[i] >> 8);
            }
            one[n++] = (uint8_t)refused[i];
            one[n++] = 0u;
            CHECK_EQ_U(urdos_sd_store_tlvs(&fs, 1u, one, n), URDOS_SD_STORE_REFUSED);
        }
        /*
         * '85' is SCP81's now (GP Amendment B v1.2 clause 3.8): of null length it removes a set there is
         * none of; one that is no Table 3-4 value is malformed ('6A80'); 'A5' alike.
         */
        one[0] = 0x85u;
        one[1] = 0u;
        CHECK_EQ_U(urdos_sd_store_tlvs(&fs, 1u, one, 2u), URDOS_SD_STORE_OK);
        one[1] = 1u;
        one[2] = 0x00u;
        CHECK_EQ_U(urdos_sd_store_tlvs(&fs, 1u, one, 3u), URDOS_SD_STORE_MALFORMED);
        one[0] = 0xA5u;
        CHECK_EQ_U(urdos_sd_store_tlvs(&fs, 1u, one, 3u), URDOS_SD_STORE_MALFORMED);
    }
    /* Every cut of a DGI does not read; nor does nothing; a length past the data neither. */
    for (size_t n = 1u; n < sizeof(iin); n++) {
        memcpy(cut, iin, n);
        CHECK_EQ_U(urdos_sd_store_dgis(&fs, 2u, cut, n), URDOS_SD_STORE_MALFORMED);
    }
    CHECK_EQ_U(urdos_sd_store_dgis(&fs, 2u, iin, 0u), URDOS_SD_STORE_MALFORMED);
    memcpy(cut, iin, sizeof(iin));
    cut[2] = 0x09u;
    CHECK_EQ_U(urdos_sd_store_dgis(&fs, 2u, cut, sizeof(iin)), URDOS_SD_STORE_MALFORMED);
    CHECK(urdos_fs_object_find_variant(&fs, URDOS_OBJECT_SD_STORE, urdos_fs_mf(&fs), 2u) == URDOS_OBJECT_NONE);
    /*
     * A109: a supplementary domain's room, 136: an object of 127 octets whole (129 with its
     * tag and length), one of 5 more (7), then FULL; a domain past the table: no store.
     */
    {
        uint8_t big[2u + URDOS_SD_STORE_VALUE_MAX];

        memset(big, 0x11, sizeof(big));
        big[0] = 0x42u;
        big[1] = 0x7Fu;
        CHECK_EQ_U(urdos_sd_store_tlvs(&fs, 3u, big, 2u + 0x7Fu), URDOS_SD_STORE_OK);
        big[0] = 0x45u;
        big[1] = 0x05u;
        CHECK_EQ_U(urdos_sd_store_tlvs(&fs, 3u, big, 2u + 5u), URDOS_SD_STORE_OK);
        big[0] = 0x5Fu;
        big[1] = 0x20u;
        big[2] = 0x00u;
        CHECK_EQ_U(urdos_sd_store_tlvs(&fs, 3u, big, 3u), URDOS_SD_STORE_FULL);
        CHECK_EQ_U(urdos_sd_store_tlvs(&fs, URDOS_SD_MAX, big, 2u), URDOS_SD_STORE_STORAGE);
    }
    /* A record that is not one (an object's room past the record) is no store: nothing read, nothing written over it. */
    {
        urdos_object object = urdos_fs_object_find_variant(&fs, URDOS_OBJECT_SD_STORE, urdos_fs_mf(&fs), 1u);
        uint8_t bad[2] = { 0x05u, 0x00u };

        CHECK(object != URDOS_OBJECT_NONE && urdos_fs_object_write(&fs, object, 0u, bad, 1u));
        CHECK(urdos_fs_object_write(&fs, object, 3u, &bad[0], 1u));
        CHECK(!urdos_sd_store_get(&fs, 1u, 0x42u, out, sizeof(out), &len));
        CHECK_EQ_U(urdos_sd_store_dgis(&fs, 1u, iin, sizeof(iin)), URDOS_SD_STORE_STORAGE);
    }
}

static void test_key_versions(void)
{
    static const struct {
        unsigned first;
        unsigned last;
        bool kept;
        bool scp03;
    } rows[] = {
        { 0x01u, 0x0Fu, true, false },  /* SCP80 */
        { 0x10u, 0x10u, false, false }, /* other SCP protocols */
        { 0x11u, 0x11u, true, false },  /* ETSI: the DAP key set (TS 102 226 v19 clause 8.2.1.3.2.2.3) */
        { 0x12u, 0x17u, false, false }, /* other SCP protocols */
        { 0x18u, 0x1Fu, false, false }, /* SCP11 */
        { 0x20u, 0x2Fu, false, false }, /* SCP02 */
        { 0x30u, 0x3Fu, true, true },   /* SCP03 */
        { 0x40u, 0x4Fu, false, false }, /* SCP81 */
        { 0x50u, 0x6Fu, false, false }, /* other SCP protocols */
    };
    static const uint8_t counter[URDOS_SD_COUNTER] = { 0, 0, 0, 0, 7 };
    urdos_sd_key key;
    urdos_sd_keyset set;
    unsigned version;
    size_t r;

    for (version = 0u; version <= 0xFFu; version++) {
        bool kept = false;
        bool scp03 = false;

        for (r = 0u; r < sizeof(rows) / sizeof(rows[0]); r++) {
            if (version >= rows[r].first && version <= rows[r].last) {
                kept = rows[r].kept;
                scp03 = rows[r].scp03;
            }
        }
        CHECK(urdos_sd_keyset_version((uint8_t)version) == kept);
        CHECK(urdos_sd_scp03_version((uint8_t)version) == scp03);
    }
    fresh();
    memset(&key, 0, sizeof(key));
    key.type = 0x88u;
    key.len = 16u;
    key.data[0] = 0x80u;
    CHECK_EQ_U(urdos_sd_key_put(&fs, 3u, 0x01u, 1u, &key, NULL), URDOS_FS_OK);
    key.data[0] = 0x03u;
    CHECK_EQ_U(urdos_sd_key_put(&fs, 3u, 0x31u, 1u, &key, counter), URDOS_FS_OK);
    key.len = 32u;
    CHECK_EQ_U(urdos_sd_key_put(&fs, 3u, 0x31u, 3u, &key, NULL), URDOS_FS_OK);
    CHECK_EQ_U(urdos_sd_key_put(&fs, 3u, 0x31u, 3u, &key, NULL), URDOS_FS_ERR_DUPLICATE_FID);
    for (version = 0x40u; version <= 0x4Fu; version++) {
        CHECK_EQ_U(urdos_sd_key_put(&fs, 3u, (uint8_t)version, 1u, &key, NULL), URDOS_FS_ERR_PARAMETER);
    }
    /* The DAP set '11' is a set of its own beside '01' (both have the lower four bits '1'): each keeps its key '02'. */
    key.len = 16u;
    key.data[0] = 0x01u;
    CHECK_EQ_U(urdos_sd_key_put(&fs, 3u, 0x01u, 2u, &key, NULL), URDOS_FS_OK);
    CHECK(!urdos_sd_keyset_read(&fs, 3u, 0x11u, &set));
    key.data[0] = 0x11u;
    CHECK_EQ_U(urdos_sd_key_put(&fs, 3u, 0x11u, 2u, &key, NULL), URDOS_FS_OK);
    CHECK(urdos_sd_keyset_read(&fs, 3u, 0x01u, &set) && set.keys[1].data[0] == 0x01u && set.keys[0].data[0] == 0x80u);
    CHECK(urdos_sd_keyset_read(&fs, 3u, 0x11u, &set) && set.keys[1].data[0] == 0x11u && set.keys[0].type == 0u);
    CHECK(urdos_sd_keyset_read(&fs, 3u, 0x01u, &set) && set.keys[0].data[0] == 0x80u && set.counter[4] == 0u);
    CHECK(urdos_sd_keyset_read(&fs, 3u, 0x31u, &set) && set.keys[0].data[0] == 0x03u && set.keys[2].len == 32u && set.counter[4] == 7u);
    CHECK(!urdos_sd_keyset_read(&fs, 3u, 0x30u, &set));
    CHECK(!urdos_sd_keyset_read(&fs, 3u, 0x21u, &set));
    CHECK(urdos_fs_object_find_variant(&fs, URDOS_OBJECT_KEYSET_SCP03, urdos_fs_mf(&fs), 0x31u) != URDOS_OBJECT_NONE);
    CHECK(urdos_fs_object_find_variant(&fs, URDOS_OBJECT_KEYSET, urdos_fs_mf(&fs), 0x31u) != URDOS_OBJECT_NONE);
    CHECK(urdos_sd_counter_write(&fs, 3u, 0x31u, (const uint8_t[URDOS_SD_COUNTER]){ 0, 0, 0, 1, 2 }));
    CHECK(!urdos_sd_counter_write(&fs, 3u, 0x32u, counter));
    CHECK(!urdos_sd_counter_write(&fs, 3u, 0x41u, counter));
    CHECK(urdos_sd_keyset_read(&fs, 3u, 0x31u, &set) && set.counter[3] == 1u && set.counter[4] == 2u);
    CHECK(urdos_sd_keyset_read(&fs, 3u, 0x01u, &set) && set.counter[4] == 0u);
}

/*
 * urdos_sd_record_profile, the image tool's key record under the rules of the card's installer (core/src/pkg_sd.c
 * record_ends): the records' versions alone (urdos_sd_record_version, every version), key identifiers '01' to
 * '7F' (CIC v2.1 Table 4-1), the domain made, SCP81's access and usage, the key and attribute checks, one add.
 */
static void test_record_profile(void)
{
    static const uint8_t aid[8] = { 0xA0u, 0x00u, 0x00u, 0x01u, 0x51u, 0x00u, 0x00u, 0x00u };
    urdos_sd sd;
    urdos_sd_record r;
    urdos_sd_record back;
    unsigned version;

    fresh();
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = sizeof(aid);
    memcpy(sd.aid, aid, sizeof(aid));
    sd.privileges[0] = 0x82u;
    sd.privileges[1] = 0xDCu;
    sd.life_cycle = 0x0Fu;
    CHECK_EQ_U(urdos_sd_create(&fs, 0u, &sd), URDOS_FS_OK);
    memset(&r, 0, sizeof(r));
    r.count = 1u;
    r.c[0].type = URDOS_SD_AES_TYPE;
    r.c[0].len = 16u;
    r.values_len = 16u;
    /* A version of no record '6A88' before anything else; a record's version reaches the domain, which is not made ('6F00'). */
    for (version = 0u; version <= 0xFFu; version++) {
        r.version = (uint8_t)version;
        r.id = 1u;
        CHECK_EQ_U(urdos_sd_record_profile(&fs, 5u, &r), urdos_sd_record_version((uint8_t)version) ? URDOS_SW_TECHNICAL_PROBLEM
                                                                                                  : URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    }
    CHECK(!urdos_sd_record_version(0x74u) && urdos_sd_record_version(0x18u) && urdos_sd_record_version(0x4Fu) && urdos_sd_record_version(0x7Fu));
    r.version = 0x70u;
    r.id = 0u;
    CHECK_EQ_U(urdos_sd_record_profile(&fs, 0u, &r), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    r.id = 0x80u;
    CHECK_EQ_U(urdos_sd_record_profile(&fs, 0u, &r), URDOS_SW_REFERENCED_DATA_NOT_FOUND);
    /* SCP81's: the default access ('01', a key that is no secure channel's key set's) and no usage, whatever was given. */
    r.version = 0x40u;
    r.id = 1u;
    r.attr.access = 0x05u;
    r.attr.usage_len = 1u;
    r.attr.usage[0] = 0x18u;
    CHECK_EQ_U(urdos_sd_record_profile(&fs, 0u, &r), URDOS_SW_OK);
    CHECK(urdos_sd_record_read(&fs, 0u, 0x40u, 1u, &back) && back.attr.access == URDOS_SD_ACCESS_DOMAIN && back.attr.usage_len == 0u
          && back.attr.access_given == 1u && back.c[0].type == URDOS_SD_AES_TYPE && back.c[0].len == 16u);
    /* Elsewhere the keyAccess is checked against Table 11-19 and kept with the usage; the key itself by urdos_sd_key_check. */
    r.version = 0x70u;
    r.id = 0x7Fu;
    r.attr.access = 0x05u;
    r.attr.usage_len = 1u;
    CHECK_EQ_U(urdos_sd_record_profile(&fs, 0u, &r), URDOS_SW_INCORRECT_DATA);
    CHECK(!urdos_sd_record_read(&fs, 0u, 0x70u, 0x7Fu, &back));
    r.attr.access = 0x02u;
    r.attr.usage[0] = 0x82u;
    r.c[0].type = URDOS_KEY_TLS_PSK;
    CHECK_EQ_U(urdos_sd_record_profile(&fs, 0u, &r), URDOS_SW_INCORRECT_DATA);
    r.c[0].type = URDOS_SD_AES_TYPE;
    CHECK_EQ_U(urdos_sd_record_profile(&fs, 0u, &r), URDOS_SW_OK);
    CHECK(urdos_sd_record_read(&fs, 0u, 0x70u, 0x7Fu, &back) && back.attr.access == 0x02u && back.attr.usage_len == 1u && back.attr.usage[0] == 0x82u
          && back.attr.access_given == 1u);
    /* Added once: the same key again is '6A80' (urdos_sd_record_keep, URDOS_SD_KEEP_ADD). */
    CHECK_EQ_U(urdos_sd_record_profile(&fs, 0u, &r), URDOS_SW_INCORRECT_DATA);
}

/* ---- a domain made with the object of its OTA counters, or not at all ---- */

/* The file system on the first `size` octets of the memory, with `objects` entries and an MF. */
static urdos_storage small_storage;

static void fresh_small(uint32_t size, uint16_t objects)
{
    urdos_file_spec mf;
    urdos_node made = URDOS_NODE_NONE;

    memset(memory, 0, sizeof(memory));
    small_storage = plain;
    small_storage.size = size;
    CHECK_EQ_U(urdos_fs_format(&fs, &small_storage, 4u, 0u, objects), URDOS_FS_OK);
    memset(&mf, 0, sizeof(mf));
    mf.kind = URDOS_FILE_MF;
    mf.parent = URDOS_NODE_NONE;
    mf.lcs = URDOS_LCS_ACTIVATED;
    mf.arr_fid = 0x2F06u;
    mf.arr_record = 1u;
    mf.link = URDOS_NODE_NONE;
    CHECK_EQ_U(urdos_fs_create(&fs, &mf, &made), URDOS_FS_OK);
}

/* Objects of no domain (key records' kind, variants from `variant` up) until the room left is `left`; the count made. */
static unsigned fill_to(uint32_t left, uint8_t variant)
{
    static const uint8_t filler[URDOS_OBJECT_SIZE_MAX] = { 0u };
    urdos_object_info info;
    unsigned made = 0u;

    memset(&info, 0, sizeof(info));
    info.kind = URDOS_OBJECT_SD_KEY;
    info.owner = urdos_fs_mf(&fs);
    /* Bounded: each object takes at least one octet of a room of at most the memory's size, and 64 at most are made. */
    while (urdos_fs_room(&fs) > left && made < 64u) {
        uint32_t more = urdos_fs_room(&fs) - left;

        info.variant = (uint8_t)(variant + made);
        info.size = (uint16_t)((more > URDOS_OBJECT_SIZE_MAX) ? URDOS_OBJECT_SIZE_MAX : more);
        if (urdos_fs_object_create(&fs, &info, filler) != URDOS_FS_OK) {
            break;
        }
        made++;
    }
    return made;
}

static bool counters_there(uint8_t index)
{
    return urdos_fs_object_find_variant(&fs, URDOS_OBJECT_OTA_COUNTERS, urdos_fs_mf(&fs), index) != URDOS_OBJECT_NONE;
}

static bool record_there(uint8_t index)
{
    return urdos_fs_object_find_variant(&fs, URDOS_OBJECT_SD, urdos_fs_mf(&fs), index) != URDOS_OBJECT_NONE;
}

static void test_with_counters(void)
{
    static const uint8_t damaged[URDOS_OTA_COUNTER_RECORD] = { 0xB0u, 0x00u, 0x01u, 0x01u, 0u, 0u, 0u, 0u, 9u };
    uint8_t raw[URDOS_OTA_COUNTER_OCTETS];
    uint8_t free_raw[URDOS_OTA_COUNTER_OCTETS];
    urdos_object_info info;
    urdos_fs unmounted;
    urdos_sd sd;
    unsigned long writes;

    memset(free_raw, 0, sizeof(free_raw));
    memset(&sd, 0, sizeof(sd));
    sd.aid_len = 5u;
    sd.aid[0] = 0xA0u;
    sd.life_cycle = 0x0Fu;
    /* Made with the domain, every record free, before any counter is written. */
    fresh();
    CHECK_EQ_U(urdos_sd_create(&fs, 3u, &sd), URDOS_FS_OK);
    CHECK(record_there(3u));
    CHECK(raw_object(URDOS_OBJECT_OTA_COUNTERS, 3u, raw, URDOS_OTA_COUNTER_OCTETS) && memcmp(raw, free_raw, sizeof(raw)) == 0);
    CHECK_EQ_U(urdos_ota_counters_in_use(&fs, 3u), 0u);
    /* An index taken: made twice, the object left as it is. */
    CHECK_EQ_U(urdos_sd_create(&fs, 3u, &sd), URDOS_FS_ERR_DUPLICATE_FID);
    CHECK(counters_there(3u));
    /* Removed with the domain. */
    CHECK_EQ_U(urdos_sd_remove(&fs, 3u), URDOS_FS_OK);
    CHECK(!counters_there(3u) && !record_there(3u));
    /* An object at an index no domain holds is no domain's: the domain made there gets one of its own, empty. */
    memset(&info, 0, sizeof(info));
    info.kind = URDOS_OBJECT_OTA_COUNTERS;
    info.variant = 5u;
    info.owner = urdos_fs_mf(&fs);
    info.size = sizeof(damaged);
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, damaged), URDOS_FS_OK);
    CHECK_EQ_U(urdos_sd_create(&fs, 5u, &sd), URDOS_FS_OK);
    CHECK(raw_object(URDOS_OBJECT_OTA_COUNTERS, 5u, raw, URDOS_OTA_COUNTER_OCTETS) && memcmp(raw, free_raw, sizeof(raw)) == 0);
    CHECK_EQ_U(urdos_ota_counters_make(&fs, URDOS_SD_MAX), URDOS_FS_ERR_PARAMETER);
    /* A file system not mounted makes nothing. */
    memset(&unmounted, 0, sizeof(unmounted));
    CHECK_EQ_U(urdos_sd_create(&unmounted, 0u, &sd), URDOS_FS_ERR_FORMAT);

    /* One object entry free (an MF and two of three taken): refused before anything is written. */
    fresh_small(4096u, 3u);
    CHECK_EQ_U(fill_to(urdos_fs_room(&fs) - 2u, 0u), 1u);
    CHECK_EQ_U(fill_to(urdos_fs_room(&fs) - 1u, 1u), 1u);
    CHECK(urdos_sd_objects_room(&fs, 1u, URDOS_OTA_COUNTER_OCTETS + URDOS_SD_SIZE));
    writes = memory_writes;
    CHECK_EQ_U(urdos_sd_create(&fs, 0u, &sd), URDOS_FS_ERR_FULL);
    CHECK(!record_there(0u) && !counters_there(0u));
    CHECK_EQ_U(memory_writes, writes);

    /* Entries free, the room for the counters and not for the record: the counters' object taken back. */
    fresh_small(4096u, 24u);
    CHECK(fill_to(URDOS_OTA_COUNTER_OCTETS + URDOS_SD_SIZE - 1u, 0u) > 0u);
    CHECK_EQ_U(urdos_fs_room(&fs), URDOS_OTA_COUNTER_OCTETS + URDOS_SD_SIZE - 1u);
    CHECK_EQ_U(urdos_sd_create(&fs, 0u, &sd), URDOS_FS_ERR_FULL);
    CHECK(!record_there(0u) && !counters_there(0u));
    CHECK_EQ_U(urdos_fs_room(&fs), URDOS_OTA_COUNTER_OCTETS + URDOS_SD_SIZE - 1u);
    /* No room for the counters either: nothing. */
    CHECK(fill_to(URDOS_OTA_COUNTER_OCTETS - 1u, 0x20u) > 0u);
    CHECK_EQ_U(urdos_sd_create(&fs, 0u, &sd), URDOS_FS_ERR_FULL);
    CHECK(!record_there(0u) && !counters_there(0u));
    /* One octet more of room and both go in. */
    CHECK_EQ_U(urdos_fs_object_delete(&fs, urdos_fs_object_find_variant(&fs, URDOS_OBJECT_SD_KEY, urdos_fs_mf(&fs), 0u)), URDOS_FS_OK);
    CHECK_EQ_U(urdos_sd_create(&fs, 0u, &sd), URDOS_FS_OK);
    CHECK(record_there(0u) && counters_there(0u));
}

void test_sd(void)
{
    test_key_types();
    test_access_domains();
    test_layouts();
    test_functions();
    test_key_versions();
    test_data_store();
    test_record_profile();
    test_with_counters();
}
