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

/* UrdOS tests: a small image of a USIM and an ISIM (tests/naa_image.h). */
#include "naa_image.h"

#include <string.h>

#include "check.h"
#include "support.h"
#include "urdos/aka.h"
#include "urdos/card.h"
#include "urdos/random.h"
#include "urdos/sqn.h"

naa_image_spec naa_spec;
naa_tree_t naa_tree;

static const uint8_t USIM_AID[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0x49, 0xFF, 0x05, 0x89 };
static const uint8_t ISIM_AID[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x04, 0xFF, 0x49, 0xFF, 0x05, 0x89 };

void naa_spec_default(void)
{
    memset(&naa_spec, 0, sizeof(naa_spec));
    naa_spec.options = NAA_IMAGE_GBA;
    /* Services 27 and 38 (byte 4 b3, byte 5 b6) and 68 (byte 9 b4). */
    naa_spec.ust = "0000000420000000080000000000000000000000";
    /* Service 2 (byte 1 b2). */
    naa_spec.ist = "020000";
    /* "user@ims.example.test" in a NAI TLV. */
    naa_spec.impi = "8015757365724069 6D732E6578616D706C652E74657374";
    naa_spec.gbanl_records = 3u;
    naa_spec.gbanl_record_len = 64u;
    naa_spec.imsi = "080910101032547698";
    naa_spec.routing = "F0FFFFFF";
    naa_spec.suci_info = "A0020000";
    naa_spec.nid = "01123456789A";
    naa_spec.pst = "FF07";
    naa_spec.prose5g_st = "FF1F";
    naa_spec.eaka = "01";
    naa_spec.iccid = "98881000000000000010";
}

urdos_features naa_features(uint16_t functions)
{
    urdos_features features = urdos_build_features;

    features.functions = functions;
    return features;
}

static urdos_node node(uint8_t kind, uint16_t fid, urdos_node parent, uint32_t size, uint16_t record_length, uint8_t records,
                       const uint8_t *name, uint8_t name_len, const char *content)
{
    static uint8_t bytes[512];
    urdos_file_spec spec;
    urdos_node made = URDOS_NODE_NONE;

    memset(&spec, 0, sizeof(spec));
    spec.kind = kind;
    spec.shareable = true;
    spec.fid = fid;
    spec.parent = parent;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x2F06u;
    spec.arr_record = 1u;
    spec.size = size;
    spec.record_length = record_length;
    spec.record_count = records;
    spec.df_name = name;
    spec.df_name_len = name_len;
    spec.link = URDOS_NODE_NONE;
    CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &made), URDOS_FS_OK);
    if (content != NULL) {
        size_t n = hex_bytes(content, bytes, sizeof(bytes));

        CHECK(urdos_fs_write(&ref_fs, made, 0u, bytes, n));
    }
    return made;
}

static urdos_node transparent(uint16_t fid, urdos_node parent, const char *content, uint32_t size)
{
    uint8_t bytes[512];

    if (size == 0u) {
        size = (uint32_t)hex_bytes(content, bytes, sizeof(bytes));
    }
    return node(URDOS_FILE_EF_TRANSPARENT, fid, parent, size, 0u, 0u, NULL, 0u, content);
}

static urdos_node records(uint16_t fid, urdos_node parent, uint16_t length, uint8_t count)
{
    static uint8_t ff[255u * 8u];
    urdos_node made = node(URDOS_FILE_EF_LINEAR_FIXED, fid, parent, 0u, length, count, NULL, 0u, NULL);

    memset(ff, 0xFF, sizeof(ff));
    CHECK((uint32_t)length * count <= sizeof(ff));
    CHECK(urdos_fs_write(&ref_fs, made, 0u, ff, (uint32_t)length * count));
    return made;
}

static void milenage(urdos_node adf, const char *key_and_opc)
{
    static const uint8_t zeros[URDOS_SQN_ARRAY];
    uint8_t parameters[URDOS_AKA_MILENAGE_SIZE];

    /* K, OPc, r1 to r5, c1 to c5 as TS 35.206 has them, then sqnOptions, sqnDelta, sqnAgeLimit (the profile's defaults). */
    CHECK_EQ_U(hex_bytes(key_and_opc, parameters, 32u), 32u);
    CHECK_EQ_U(hex_bytes("4000204060"
                         "00000000000000000000000000000000" "00000000000000000000000000000001"
                         "00000000000000000000000000000002" "00000000000000000000000000000004"
                         "00000000000000000000000000000008",
                         &parameters[32], 85u),
               85u);
    CHECK_EQ_U(hex_bytes("02" "000010000000" "000010000000", &parameters[URDOS_AKA_MILENAGE_AT_SQN_OPTIONS], URDOS_AKA_RULES_LEN),
               URDOS_AKA_RULES_LEN);
    CHECK_EQ_U(urdos_aka_create_milenage(&ref_fs, adf, 0x00u, parameters, zeros), URDOS_FS_OK);
}

void naa_fresh(const urdos_features *features)
{
    const unsigned o = naa_spec.options;
    urdos_object_info info = { URDOS_OBJECT_SEED, 0u, 0u, 0u, URDOS_RANDOM_SEED_LEN };
    uint8_t seed[URDOS_RANDOM_SEED_LEN];

    memset(&naa_tree, 0xFF, sizeof(naa_tree));
    test_storage_reset(&test_store, TEST_STORAGE_SIZE);
    /* Two AKA objects, two arrays, the seed, and one GBA object for each application. */
    CHECK_EQ_U(urdos_fs_format(&ref_fs, &test_store.api, 32u, 0u, (naa_spec.objects != 0u) ? naa_spec.objects : (o & NAA_IMAGE_NO_ROOM) != 0u ? 5u : 8u),
               URDOS_FS_OK);
    naa_tree.mf = node(URDOS_FILE_MF, 0x3F00u, URDOS_NODE_NONE, 0u, 0u, 0u, NULL, 0u, NULL);
    (void)node(URDOS_FILE_EF_LINEAR_FIXED, 0x2F06u, naa_tree.mf, 0u, 8u, 1u, NULL, 0u, "8001039000FFFFFF");
    if ((o & NAA_IMAGE_ICCID) != 0u) {
        (void)transparent(0x2FE2u, naa_tree.mf, naa_spec.iccid, 0u);
    }
    naa_tree.usim = node(URDOS_FILE_ADF, 0u, naa_tree.mf, 0u, 0u, 0u, USIM_AID, sizeof(USIM_AID), NULL);
    naa_tree.ust = transparent(0x6F38u, naa_tree.usim, naa_spec.ust, 0u);
    if ((o & NAA_IMAGE_GBA) != 0u) {
        naa_tree.gbabp = transparent(0x6FD6u, naa_tree.usim, NULL, 50u);
        CHECK(urdos_fs_write(&ref_fs, naa_tree.gbabp, 0u,
                             (const uint8_t[50]){ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                                  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                                  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                                  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF },
                             50u));
        naa_tree.gbanl = records(0x6FDAu, naa_tree.usim, naa_spec.gbanl_record_len, naa_spec.gbanl_records);
    }
    if ((o & NAA_IMAGE_MBMS) != 0u) {
        naa_tree.msk = records(0x6FD7u, naa_tree.usim, 20u, 2u);
        naa_tree.muk = records(0x6FD8u, naa_tree.usim, 40u, 2u);
    }
    if ((o & NAA_IMAGE_SUCI) != 0u) {
        urdos_node df;

        (void)transparent(0x6F07u, naa_tree.usim, naa_spec.imsi, 0u);
        (void)transparent(0x6FADu, naa_tree.usim, "00000002", 0u);
        df = node(URDOS_FILE_DF, 0x5FC0u, naa_tree.usim, 0u, 0u, 0u, NULL, 0u, NULL);
        (void)transparent(0x4F0Au, df, naa_spec.routing, 0u);
        df = node(URDOS_FILE_DF, 0x5FD0u, naa_tree.usim, 0u, 0u, 0u, NULL, 0u, NULL);
        (void)transparent(0x4F01u, df, naa_spec.suci_info, 0u);
        df = node(URDOS_FILE_DF, 0x5FE0u, naa_tree.usim, 0u, 0u, 0u, NULL, 0u, NULL);
        naa_tree.nid = records(0x4F02u, df, 6u, 1u);
        if (naa_spec.nid != NULL) {
            uint8_t nid[6];

            CHECK_EQ_U(hex_bytes(naa_spec.nid, nid, sizeof(nid)), sizeof(nid));
            CHECK(urdos_fs_write(&ref_fs, naa_tree.nid, 0u, nid, sizeof(nid)));
        }
    }
    if ((o & NAA_IMAGE_PROSE) != 0u) {
        urdos_node df = node(URDOS_FILE_DF, 0x5F90u, naa_tree.usim, 0u, 0u, 0u, NULL, 0u, NULL);

        naa_tree.pst = transparent(0x4F10u, df, naa_spec.pst, 0u);
        df = node(URDOS_FILE_DF, 0x5FF0u, naa_tree.usim, 0u, 0u, 0u, NULL, 0u, NULL);
        naa_tree.prose5g_st = transparent(0x4F01u, df, naa_spec.prose5g_st, 0u);
    }
    milenage(naa_tree.usim, TEST_MILENAGE_K TEST_MILENAGE_OPC);
    if ((o & NAA_IMAGE_PAIRING) != 0u) {
        uint8_t record[18];

        naa_tree.ial = records(0x6FF0u, naa_tree.usim, 18u, 3u);
        for (uint8_t i = 0u; i < 3u; i++) {
            if (naa_spec.ial[i] != NULL) {
                memset(record, 0xFF, sizeof(record));
                (void)hex_bytes(naa_spec.ial[i], record, sizeof(record));
                CHECK(urdos_fs_write_record(&ref_fs, naa_tree.ial, (uint8_t)(i + 1u), record));
            }
        }
        naa_tree.ips = node(URDOS_FILE_EF_CYCLIC, 0x6FF1u, naa_tree.usim, 0u, 4u, 4u, NULL, 0u, NULL);
        naa_tree.ipd = records(0x6FF2u, naa_tree.usim, 10u, 2u);
    }
    if ((o & NAA_IMAGE_EAKA) != 0u) {
        naa_tree.eaka = transparent(0x6F01u, naa_tree.usim, naa_spec.eaka, 0u);
    }
    if ((o & NAA_IMAGE_NO_ISIM) == 0u) {
        naa_tree.isim = node(URDOS_FILE_ADF, 0u, naa_tree.mf, 0u, 0u, 0u, ISIM_AID, sizeof(ISIM_AID), NULL);
        naa_tree.impi = transparent(0x6F02u, naa_tree.isim, naa_spec.impi, 0u);
        naa_tree.ist = transparent(0x6F07u, naa_tree.isim, naa_spec.ist, 0u);
        if ((o & NAA_IMAGE_GBA) != 0u) {
            naa_tree.isim_gbabp = transparent(0x6FD5u, naa_tree.isim, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 0u);
            naa_tree.isim_gbanl = records(0x6FD7u, naa_tree.isim, naa_spec.gbanl_record_len, naa_spec.gbanl_records);
        }
        milenage(naa_tree.isim, TEST_ISIM_MILENAGE_K TEST_ISIM_MILENAGE_OPC);
    }
    info.owner = naa_tree.mf;
    CHECK_EQ_U(hex_bytes(test_image_seed, seed, sizeof(seed)), sizeof(seed));
    CHECK_EQ_U(urdos_fs_object_create(&ref_fs, &info, seed), URDOS_FS_OK);
    urdos_card_init(&card, features, &ref_fs);
    (void)urdos_card_set_platform(&card, NULL, NULL, NULL, 0u);
    urdos_card_power_on(&card);
}
