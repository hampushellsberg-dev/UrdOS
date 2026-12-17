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

/* UrdOS tests: the USIM test algorithm, the objects that hold its key, and AUTHENTICATE. */
#include <string.h>

#include "check.h"
#include "urdos/aka.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"
#define ISIM "A0000000871004FF49FF0589"
#define FOREIGN "F0000000011004FF49FF0589"
#define PIN1 "30303030FFFFFFFF"

/*
 * The vectors. The first is worked out by hand from 3GPP TS 34.108 v15.2 clause 8.1.2.1:
 *   K     00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
 *   RAND  FF EE DD CC BB AA 99 88 77 66 55 44 33 22 11 00
 *   XDOUT FF EF DF CF BF AF 9F 8F 7F 6F 5F 4F 3F 2F 1F 0F   (step 1, K XOR RAND)
 *   CK    XDOUT from bit 8, IK from bit 16, both wrapping round; AK bits 24 to 71: CF BF AF 9F 8F 7F
 *   SQN 00 00 00 00 00 21, AMF 80 00: CDOUT 00 00 00 00 00 21 80 00, MAC = XDOUT[0..63] XOR CDOUT
 *   AUTN = SQN XOR AK || AMF || MAC = CF BF AF 9F 8F 5E | 80 00 | FF EF DF CF BF 8E 1F 8F
 * The others come from tests/aka_reference.py, which works on the bit strings of the text and gives
 * this first one as well.
 */
#define HAND_KEY "000102030405060708090A0B0C0D0E0F"
#define HAND_RAND "FFEEDDCCBBAA99887766554433221100"
#define HAND_AUTN "CFBFAF9F8F5E8000FFEFDFCFBF8E1F8F"
#define HAND_RES "FFEFDFCFBFAF9F8F7F6F5F4F3F2F1F0F"
#define HAND_CK "EFDFCFBFAF9F8F7F6F5F4F3F2F1F0FFF"
#define HAND_IK "DFCFBFAF9F8F7F6F5F4F3F2F1F0FFFEF"

#define RAND_1 "23553CBE9637A89D218AE64DAE47BF35"
#define AUTN_1 "5219966E3C3EB9B9CCDF9A7D34250733"
#define RES_1 "33442EAD8222BE8A3993FC56B25AA12A"
#define CK_1 "442EAD8222BE8A3993FC56B25AA12A33"
#define IK_1 "2EAD8222BE8A3993FC56B25AA12A3344"
#define KC_1 "0529CB4867BFAADD"
#define SRES_1 "3AAFCD5B"
/* The same challenge with AMF 'FF FF', and the AUTS it is answered with. */
#define AUTN_RESYNC "5219966E3C3EFFFFCCDF9A7D34254175"
#define AUTS_1 "5219966E3C3ECCDF9A7D3425BE8A"

#define RAND_2 "0123456789ABCDEFFEDCBA9876543210"
#define AUTN_2 "749DBEDBF2E780001132577497BF5BF8"
#define RES_2_64 "113257749DBEDBF8"
#define CK_2 "3257749DBEDBF8E6C5A0836A492C0F11"
#define IK_2 "57749DBEDBF8E6C5A0836A492C0F1132"
#define SRES_2_64 "8C8C8C8C"

#define RAND_3 "C0FFEE00DEADBEEF0BADF00D12345678"
#define AUTN_3 "13CAB8A807EC0001D0EEFC133547A8F9"
#define RES_3_32 "D0EEFC13"
#define KC_3 "4C13C155717F5C99"

/* The second application's key with challenge 2 and a RES of 64 bits. */
#define ISIM_AUTN_2 "C42D0E6B42578000A182E7C4270FEB48"
#define ISIM_RES_2 "A182E7C42D0E6B48"
#define ISIM_CK_2 "82E7C42D0E6B4856751033DAF99CBFA1"
#define ISIM_IK_2 "E7C42D0E6B4856751033DAF99CBFA182"

static bool is_hex(const uint8_t *bytes, size_t len, const char *hex)
{
    uint8_t expected[64];
    size_t n = hex_bytes(hex, expected, sizeof(expected));

    return n == len && memcmp(bytes, expected, n) == 0;
}

static urdos_aka_result run_vector(const char *key_hex, uint8_t res_len, const char *rand_hex, const char *autn_hex, urdos_aka_vector *vector)
{
    uint8_t key[16];
    uint8_t rand[16];
    uint8_t autn[16];

    CHECK_EQ_U(hex_bytes(key_hex, key, sizeof(key)), 16);
    CHECK_EQ_U(hex_bytes(rand_hex, rand, sizeof(rand)), 16);
    CHECK_EQ_U(hex_bytes(autn_hex, autn, sizeof(autn)), 16);
    return urdos_aka_test_run(key, res_len, rand, autn, vector);
}

/* ---- TCA v3.4.1 clause 8.4.2: the algorithms a profile can name ---- */
static void test_algorithm_table(void)
{
    static const struct {
        uint8_t id;
        bool built;
        const char *name;
    } rows[] = { { 1, true, "milenage" }, { 2, true, "tuak" }, { 3, true, "usim-test-algorithm" } };
    unsigned i;

    CHECK_EQ_U(urdos_aka_algorithm_row_count, sizeof(rows) / sizeof(rows[0]));
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]) && i < urdos_aka_algorithm_row_count; i++) {
        CHECK_EQ_U(urdos_aka_algorithm_rows[i].id, rows[i].id);
        CHECK_EQ_U(urdos_aka_algorithm_rows[i].built, rows[i].built);
    }
    CHECK_EQ_U(URDOS_AKA_USIM_TEST, 3);
    /* RES size, b3 to b1 of algorithmOptions: 32, 64 and 128 bits for the test algorithm; 256 is TUAK's. */
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_USIM_TEST, 0x00), 4);
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_USIM_TEST, 0x01), 8);
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_USIM_TEST, 0x02), 16);
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_USIM_TEST, 0x03), 0);
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_USIM_TEST, 0x04), 0);
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_USIM_TEST, 0x07), 0);
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_USIM_TEST, 0xFA), 16); /* the other bits are for TUAK */
    /* "In case of Milenage algorithm, RES ... size are fixed": 64 bits whatever the bits say. */
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_MILENAGE, 0x02), 8);
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_MILENAGE, 0x00), 8);
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_MILENAGE, 0xFF), 8);
    /* Tuak has the same three and a RES of 256 bits, which TS 33.102 v19.1 clause 6.3.7 has no room for. */
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_TUAK, 0x00), 4);
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_TUAK, 0x01), 8);
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_TUAK, 0x02), 16);
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_TUAK, 0x03), 0);
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_TUAK, 0x04), 0);
    CHECK_EQ_U(urdos_aka_res_len(URDOS_AKA_TUAK, 0x07), 0);
    CHECK_EQ_U(urdos_aka_res_len(0, 0x02), 0);
    CHECK_EQ_U(urdos_aka_res_len(4, 0x02), 0);
}

/* ---- 3GPP TS 34.108 v15.2 clause 8.1.2 ---- */
static void test_algorithm(void)
{
    urdos_aka_vector v;
    uint8_t key[16];
    uint8_t rand[16];
    uint8_t autn[16];
    uint8_t out8[8];
    uint8_t out4[4];
    unsigned bit;

    /* The accept case, on the hand-made vector and on three others with every RES length. */
    CHECK_EQ_U(run_vector(HAND_KEY, 16, HAND_RAND, HAND_AUTN, &v), URDOS_AKA_ACCEPTED);
    CHECK_EQ_U(v.res_len, 16);
    CHECK(is_hex(v.res, 16, HAND_RES));
    CHECK(is_hex(v.ck, 16, HAND_CK));
    CHECK(is_hex(v.ik, 16, HAND_IK));
    CHECK_EQ_U(run_vector(TEST_USIM_KEY, 16, RAND_1, AUTN_1, &v), URDOS_AKA_ACCEPTED);
    CHECK(is_hex(v.res, v.res_len, RES_1));
    CHECK(is_hex(v.ck, 16, CK_1));
    CHECK(is_hex(v.ik, 16, IK_1));
    urdos_aka_c3(v.ck, v.ik, out8);
    CHECK(is_hex(out8, 8, KC_1));
    urdos_aka_c2(v.res, v.res_len, out4);
    CHECK(is_hex(out4, 4, SRES_1));
    CHECK_EQ_U(run_vector(TEST_USIM_KEY, 8, RAND_2, AUTN_2, &v), URDOS_AKA_ACCEPTED);
    CHECK(is_hex(v.res, v.res_len, RES_2_64));
    CHECK(is_hex(v.ck, 16, CK_2));
    CHECK(is_hex(v.ik, 16, IK_2));
    urdos_aka_c2(v.res, v.res_len, out4); /* a RES of 8 bytes is filled with zeros to 16 */
    CHECK(is_hex(out4, 4, SRES_2_64));
    CHECK_EQ_U(run_vector(TEST_USIM_KEY, 4, RAND_3, AUTN_3, &v), URDOS_AKA_ACCEPTED);
    CHECK(is_hex(v.res, v.res_len, RES_3_32));
    urdos_aka_c3(v.ck, v.ik, out8);
    CHECK(is_hex(out8, 8, KC_3));
    urdos_aka_c2(v.res, v.res_len, out4);
    CHECK(is_hex(out4, 4, RES_3_32));
    /* A RES length past what the algorithm gives is cut to it. */
    CHECK_EQ_U(run_vector(TEST_USIM_KEY, 40, RAND_1, AUTN_1, &v), URDOS_AKA_ACCEPTED);
    CHECK_EQ_U(v.res_len, 16);

    /* The challenge alone gives the same RES, CK and IK. */
    CHECK_EQ_U(hex_bytes(TEST_USIM_KEY, key, sizeof(key)), 16);
    CHECK_EQ_U(hex_bytes(RAND_1, rand, sizeof(rand)), 16);
    urdos_aka_test_derive(key, 16, rand, &v);
    CHECK(is_hex(v.res, v.res_len, RES_1));
    CHECK(is_hex(v.ck, 16, CK_1));
    CHECK(is_hex(v.ik, 16, IK_1));

    /* The MAC failure case: any one bit of AUTN changed, and no key leaves the function. */
    CHECK_EQ_U(hex_bytes(AUTN_1, autn, sizeof(autn)), 16);
    for (bit = 0; bit < 128; bit++) {
        autn[bit / 8u] ^= (uint8_t)(0x80u >> (bit % 8u));
        memset(&v, 0x5A, sizeof(v));
        if (urdos_aka_test_run(key, 16, rand, autn, &v) != URDOS_AKA_MAC_FAILURE || v.res_len != 0 || v.res[0] != 0 || v.ck[5] != 0 ||
            v.ik[15] != 0) {
            CHECK(false);
            printf("  at bit %u of AUTN\n", bit);
        }
        autn[bit / 8u] ^= (uint8_t)(0x80u >> (bit % 8u));
    }
    CHECK_EQ_U(urdos_aka_test_run(key, 16, rand, autn, &v), URDOS_AKA_ACCEPTED);

    /* The SQN failure case: AMF 'FF FF' with the MAC that belongs to it, and AUTS as the answer. */
    CHECK_EQ_U(run_vector(TEST_USIM_KEY, 16, RAND_1, AUTN_RESYNC, &v), URDOS_AKA_SYNC_FAILURE);
    CHECK(is_hex(v.auts, sizeof(v.auts), AUTS_1));
    CHECK_EQ_U(v.res_len, 0);
    CHECK_EQ_U(v.ck[0], 0);
    /* One 'FF' is not the value, and a MAC that does not fit comes first. */
    CHECK_EQ_U(hex_bytes(AUTN_RESYNC, autn, sizeof(autn)), 16);
    autn[15] ^= 0x01u;
    CHECK_EQ_U(urdos_aka_test_run(key, 16, rand, autn, &v), URDOS_AKA_MAC_FAILURE);
    {
        /* AMF 'FF 00' and '00 FF' with their own MACs are accepted like any other AMF. */
        static const char *const half[] = { "5219966E3C3EFF00CCDF9A7D3425418A", "5219966E3C3E00FFCCDF9A7D3425BE75" };
        unsigned i;

        for (i = 0; i < 2; i++) {
            CHECK_EQ_U(run_vector(TEST_USIM_KEY, 16, RAND_1, half[i], &v), URDOS_AKA_ACCEPTED);
        }
    }
    /* urdos_wipe clears what it is given, and nothing beside it. */
    memset(out8, 0xEE, sizeof(out8));
    urdos_wipe(&out8[1], 6);
    CHECK(is_hex(out8, 8, "EE000000000000EE"));
}

/* ---- the objects of the image ---- */
static urdos_file_spec plain(uint8_t kind, uint16_t fid, urdos_node parent)
{
    urdos_file_spec s;

    memset(&s, 0, sizeof(s));
    s.kind = kind;
    s.fid = fid;
    s.parent = parent;
    s.lcs = URDOS_LCS_ACTIVATED;
    s.arr_fid = 0x2F06u;
    s.arr_record = 1u;
    s.link = URDOS_NODE_NONE;
    return s;
}

static void test_objects(void)
{
    static const uint8_t name_a[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0x01 };
    static const uint8_t name_b[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0x02 };
    static test_storage small;
    urdos_fs fs;
    urdos_fs other;
    urdos_file_spec s;
    urdos_object_info info;
    urdos_node mf;
    urdos_node df;
    urdos_node ef;
    urdos_node adf_a;
    urdos_node adf_b;
    uint8_t key[32];
    uint8_t back[32];
    unsigned i;

    for (i = 0; i < sizeof(key); i++) {
        key[i] = (uint8_t)(0xC0u + i);
    }
    test_storage_reset(&small, 4096u);
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 5u, 0u, URDOS_OBJECT_SLOTS + 1u), URDOS_FS_ERR_PARAMETER); /* the walk's bound */
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 5u, 0u, URDOS_OBJECT_SLOTS), URDOS_FS_OK);
    test_storage_reset(&small, 1024u);
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 5u, 0u, 55u), URDOS_FS_ERR_PARAMETER); /* 32 + 5 * 32 + 55 * 16 > 1024 */
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 5u, 0u, 1u), URDOS_FS_OK);
    CHECK_EQ_U(urdos_fs_used(&fs), 32u + 5u * 32u + 16u);
    s = plain(URDOS_FILE_MF, 0u, URDOS_NODE_NONE);
    CHECK_EQ_U(urdos_fs_create(&fs, &s, &mf), URDOS_FS_OK);
    s = plain(URDOS_FILE_DF, 0x7F10u, mf);
    CHECK_EQ_U(urdos_fs_create(&fs, &s, &df), URDOS_FS_OK);
    s = plain(URDOS_FILE_EF_TRANSPARENT, 0x2FE2u, mf);
    s.size = 4u;
    CHECK_EQ_U(urdos_fs_create(&fs, &s, &ef), URDOS_FS_OK);
    s = plain(URDOS_FILE_ADF, 0u, mf);
    s.df_name = name_a;
    s.df_name_len = sizeof(name_a);
    CHECK_EQ_U(urdos_fs_create(&fs, &s, &adf_a), URDOS_FS_OK);
    s.df_name = name_b;
    CHECK_EQ_U(urdos_fs_create(&fs, &s, &adf_b), URDOS_FS_OK);

    /* The table has one slot and holds nothing: what lies in it ('A5' from the test storage) is no object. */
    CHECK_EQ_U(urdos_fs_object_find(&fs, URDOS_OBJECT_AKA, adf_a), URDOS_OBJECT_NONE);
    CHECK(!urdos_fs_object_info(&fs, 0u, &info));
    CHECK(!urdos_fs_object_read(&fs, 0u, back, 1u));

    /* What the test algorithm cannot take is refused before anything is written. */
    CHECK_EQ_U(urdos_aka_create(&fs, adf_a, URDOS_AKA_MILENAGE, 0x02, key, 16), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create(&fs, adf_a, URDOS_AKA_TUAK, 0x02, key, 16), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create(&fs, adf_a, URDOS_AKA_TUAK, 0x02, key, 32), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create(&fs, adf_a, 0, 0x02, key, 16), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create(&fs, adf_a, 4, 0x02, key, 16), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create(&fs, adf_a, URDOS_AKA_USIM_TEST, 0x02, key, 15), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create(&fs, adf_a, URDOS_AKA_USIM_TEST, 0x02, key, 17), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create(&fs, adf_a, URDOS_AKA_USIM_TEST, 0x02, key, 32), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create(&fs, adf_a, URDOS_AKA_USIM_TEST, 0x03, key, 16), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_aka_create(&fs, adf_a, URDOS_AKA_USIM_TEST, 0x02, NULL, 16), URDOS_FS_ERR_PARAMETER);
    /* Parameters belong to an application. */
    CHECK_EQ_U(urdos_aka_create(&fs, mf, URDOS_AKA_USIM_TEST, 0x02, key, 16), URDOS_FS_ERR_PARENT);
    CHECK_EQ_U(urdos_aka_create(&fs, df, URDOS_AKA_USIM_TEST, 0x02, key, 16), URDOS_FS_ERR_PARENT);
    CHECK_EQ_U(urdos_aka_create(&fs, ef, URDOS_AKA_USIM_TEST, 0x02, key, 16), URDOS_FS_ERR_PARENT);
    CHECK_EQ_U(urdos_aka_create(&fs, 99u, URDOS_AKA_USIM_TEST, 0x02, key, 16), URDOS_FS_ERR_PARENT);
    CHECK_EQ_U(fs.object_count, 0);

    /* A storage that refuses the write leaves no object behind. */
    small.refuse_writes = true;
    CHECK_EQ_U(urdos_aka_create(&fs, adf_a, URDOS_AKA_USIM_TEST, 0x01, key, 16), URDOS_FS_ERR_STORAGE);
    small.refuse_writes = false;
    CHECK_EQ_U(fs.object_count, 0);
    CHECK_EQ_U(urdos_fs_mount(&other, &small.api), URDOS_FS_OK);
    CHECK_EQ_U(other.object_count, 0);

    {
        uint32_t used = urdos_fs_used(&fs);

        CHECK_EQ_U(urdos_aka_create(&fs, adf_a, URDOS_AKA_USIM_TEST, 0x01, key, 16), URDOS_FS_OK);
        CHECK_EQ_U(urdos_fs_used(&fs), used + 16u);
    }
    CHECK_EQ_U(urdos_fs_object_find(&fs, URDOS_OBJECT_AKA, adf_a), 0);
    CHECK_EQ_U(urdos_fs_object_find(&fs, URDOS_OBJECT_AKA, adf_b), URDOS_OBJECT_NONE);
    CHECK_EQ_U(urdos_fs_object_find(&fs, 2u, adf_a), URDOS_OBJECT_NONE);
    CHECK(urdos_fs_object_info(&fs, 0u, &info));
    CHECK_EQ_U(info.kind, URDOS_OBJECT_AKA);
    CHECK_EQ_U(info.variant, URDOS_AKA_USIM_TEST);
    CHECK_EQ_U(info.options, 0x01);
    CHECK_EQ_U(info.owner, adf_a);
    CHECK_EQ_U(info.size, 16);
    memset(back, 0, sizeof(back));
    CHECK(urdos_fs_object_read(&fs, 0u, back, 16u));
    CHECK(memcmp(back, key, 16) == 0);
    CHECK(urdos_fs_object_read(&fs, 0u, back, 4u));
    CHECK(!urdos_fs_object_read(&fs, 0u, back, 17u));
    CHECK(!urdos_fs_object_info(&fs, 1u, &info));
    /* One set per application, and no more objects than the table was made for. */
    CHECK_EQ_U(urdos_aka_create(&fs, adf_a, URDOS_AKA_USIM_TEST, 0x02, key, 16), URDOS_FS_ERR_DUPLICATE_FID);
    CHECK_EQ_U(urdos_aka_create(&fs, adf_b, URDOS_AKA_USIM_TEST, 0x02, key, 16), URDOS_FS_ERR_FULL);
    /* The fs layer on its own: a kind it does not know, an empty and an oversized object. */
    info.kind = 24u; /* 11 to 23 are other kinds of urdos/fs.h, among them 19 and 20 GBA and LKE, 21 the OTA counters, 22 and 23 the access rule applications */
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, key), URDOS_FS_ERR_PARAMETER);
    /* The eUICC's own key is the MF's too. */
    info.kind = URDOS_OBJECT_EUICC_KEY;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, key), URDOS_FS_ERR_PARENT);
    /* The card's seed is the MF's, never an application's; so are a profile's security domains, key sets and RFM. */
    info.kind = URDOS_OBJECT_SEED;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, key), URDOS_FS_ERR_PARENT);
    info.kind = URDOS_OBJECT_SD;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, key), URDOS_FS_ERR_PARENT);
    info.kind = URDOS_OBJECT_KEYSET;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, key), URDOS_FS_ERR_PARENT);
    info.kind = URDOS_OBJECT_RFM;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, key), URDOS_FS_ERR_PARENT);
    info.kind = URDOS_OBJECT_KEYSET_SCP03;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, key), URDOS_FS_ERR_PARENT);
    info.kind = 0u;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, key), URDOS_FS_ERR_PARAMETER);
    info.kind = URDOS_OBJECT_AKA;
    info.owner = adf_b;
    info.size = 0u;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, key), URDOS_FS_ERR_PARAMETER);
    info.size = URDOS_OBJECT_SIZE_MAX + 1u;
    CHECK_EQ_U(urdos_fs_object_create(&fs, &info, key), URDOS_FS_ERR_PARAMETER);

    /* A second mount reads the same object; the files beside it are untouched. */
    CHECK_EQ_U(urdos_fs_mount(&other, &small.api), URDOS_FS_OK);
    CHECK_EQ_U(other.object_count, 1);
    CHECK_EQ_U(other.object_capacity, 1);
    memset(back, 0, sizeof(back));
    CHECK(urdos_fs_object_read(&other, urdos_fs_object_find(&other, URDOS_OBJECT_AKA, adf_a), back, 16u));
    CHECK(memcmp(back, key, 16) == 0);
    CHECK(urdos_fs_read(&other, ef, 0u, back, 4u));
    CHECK(is_hex(back, 4, "FFFFFFFF"));
    /* A header that claims more objects than the table has, or an entry that points past the content. */
    small.bytes[22] = 0x00u;
    small.bytes[23] = 0x02u;
    CHECK_EQ_U(urdos_fs_mount(&other, &small.api), URDOS_FS_ERR_FORMAT);
    small.bytes[23] = 0x01u;
    small.bytes[20] = 0x7Fu; /* a table larger than the storage */
    CHECK_EQ_U(urdos_fs_mount(&other, &small.api), URDOS_FS_ERR_FORMAT);
    small.bytes[20] = 0x00u;
    CHECK_EQ_U(urdos_fs_mount(&other, &small.api), URDOS_FS_OK);
    {
        uint32_t entry = 32u + 5u * 32u;

        small.bytes[entry + 6u] = 0x7Fu; /* its size */
        CHECK_EQ_U(urdos_fs_object_find(&other, URDOS_OBJECT_AKA, adf_a), URDOS_OBJECT_NONE);
        small.bytes[entry + 6u] = 0x00u;
        small.bytes[entry + 8u] = 0x7Fu; /* where its content starts */
        CHECK(!urdos_fs_object_info(&other, 0u, &info));
        small.bytes[entry + 8u] = 0x00u;
        CHECK_EQ_U(urdos_fs_object_find(&other, URDOS_OBJECT_AKA, adf_a), 0);
    }
    /* No room for the content. */
    test_storage_reset(&small, 32u + 2u * 32u + 16u + 15u);
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 2u, 0u, 1u), URDOS_FS_OK);
    s = plain(URDOS_FILE_MF, 0u, URDOS_NODE_NONE);
    CHECK_EQ_U(urdos_fs_create(&fs, &s, &mf), URDOS_FS_OK);
    s = plain(URDOS_FILE_ADF, 0u, mf);
    s.df_name = name_a;
    s.df_name_len = sizeof(name_a);
    CHECK_EQ_U(urdos_fs_create(&fs, &s, &adf_a), URDOS_FS_OK);
    CHECK_EQ_U(urdos_aka_create(&fs, adf_a, URDOS_AKA_USIM_TEST, 0x02, key, 16), URDOS_FS_ERR_FULL);
    CHECK_EQ_U(fs.object_count, 0);
}

/* ---- AUTHENTICATE, TS 102 221 clause 11.1.16 and TS 31.102 clause 7.1 ---- */
#define AUTH_3G(rand, autn) "00 88 00 81 22 10 " rand " 10 " autn
#define AUTH_GSM(rand) "00 88 00 80 11 10 " rand

static unsigned with_response(const char *hex)
{
    unsigned sw = run_hex(hex);

    if ((sw & 0xFF00u) == 0x6100u) {
        sw = RUN(0x00, 0xC0, 0x00, 0x00, (uint8_t)(sw & 0xFFu));
    }
    return sw;
}

static void test_authenticate(void)
{
    static const uint8_t no_gsm_access[] = { 0x00, 0x00, 0x00, 0x00, 0x20 };
    static const uint8_t no_gsm_context[] = { 0x00, 0x00, 0x00, 0x04, 0x00 };
    static const uint8_t short_table[] = { 0xFF, 0xFF, 0xFF };

    fresh();
    /* No application is active; then one is, but the current directory is outside it. */
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_1, AUTN_1)), 0x6985);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 3F00"), 0x9000);
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_1, AUTN_1)), 0x6985);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7F10"), 0x9000);
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_1, AUTN_1)), 0x6985);

    /* The 3G context: 'DB', RES, CK, IK and, service 27 being available, Kc. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_1, AUTN_1)), 0x613D);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x3D), 0x9000);
    CHECK(data_is("DB 10 " RES_1 " 10 " CK_1 " 10 " IK_1 " 08 " KC_1));
    /* From a directory below the ADF as well. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 5F3B"), 0x9000);
    CHECK_EQ_U(with_response(AUTH_3G(RAND_1, AUTN_1)), 0x9000);
    CHECK(data_is("DB 10 " RES_1 " 10 " CK_1 " 10 " IK_1 " 08 " KC_1));
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 7FFF"), 0x9000);
    /* Without service 27 the answer ends with IK. */
    CHECK(urdos_fs_write(&ref_fs, tree.ust, 0u, no_gsm_access, sizeof(no_gsm_access)));
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_1, AUTN_1)), 0x6134);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x34), 0x9000);
    CHECK(data_is("DB 10 " RES_1 " 10 " CK_1 " 10 " IK_1));
    /* A service table too short to have the service does not have it. */
    CHECK(urdos_fs_write(&ref_fs, tree.ust, 0u, short_table, sizeof(short_table)));
    CHECK(urdos_fs_write(&ref_fs, tree.ust, 3u, (const uint8_t[]){ 0x00, 0x20 }, 2u));
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_1, AUTN_1)), 0x6134);

    /* The MAC failure case and the SQN failure case. */
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_1, "5219966E3C3EB9B9CCDF9A7D34250732")), 0x9862);
    CHECK_EQ_U(out_len, 2);
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_2, AUTN_1)), 0x9862);
    CHECK_EQ_U(with_response(AUTH_3G(RAND_1, AUTN_RESYNC)), 0x9000);
    CHECK(data_is("DC 0E " AUTS_1));

    /* The GSM context: SRES and Kc; with service 38 not available the context is not supported. */
    CHECK_EQ_U(run_hex(AUTH_GSM(RAND_1)), 0x610E);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x0E), 0x9000);
    CHECK(data_is("04 " SRES_1 " 08 " KC_1));
    CHECK(urdos_fs_write(&ref_fs, tree.ust, 0u, no_gsm_context, sizeof(no_gsm_context)));
    CHECK_EQ_U(run_hex(AUTH_GSM(RAND_1)), 0x9864);
    CHECK_EQ_U(with_response(AUTH_3G(RAND_1, AUTN_1)), 0x9000);
    CHECK(data_is("DB 10 " RES_1 " 10 " CK_1 " 10 " IK_1 " 08 " KC_1));

    /* P1 and P2: Table 11.18 of TS 102 221 and Table 7.1.2-1 of TS 31.102. */
    CHECK_EQ_U(run_hex("00 88 01 81 22 10 " RAND_1 " 10 " AUTN_1), 0x6A86);
    CHECK_EQ_U(run_hex("00 88 00 01 22 10 " RAND_1 " 10 " AUTN_1), 0x6A86); /* global reference data */
    CHECK_EQ_U(run_hex("00 88 00 00 22 10 " RAND_1 " 10 " AUTN_1), 0x6A86);
    CHECK_EQ_U(run_hex("00 88 00 91 22 10 " RAND_1 " 10 " AUTN_1), 0x6A86);
    CHECK_EQ_U(run_hex("00 88 00 C1 22 10 " RAND_1 " 10 " AUTN_1), 0x6A86);
    CHECK_EQ_U(run_hex("00 88 00 89 22 10 " RAND_1 " 10 " AUTN_1), 0x6A86);
    CHECK_EQ_U(run_hex("00 88 00 82 22 10 " RAND_1 " 10 " AUTN_1), 0x9864); /* VGCS/VBS */
    CHECK_EQ_U(run_hex("00 88 00 84 22 10 " RAND_1 " 10 " AUTN_1), 0x9864); /* GBA */
    CHECK_EQ_U(run_hex("00 88 00 83 22 10 " RAND_1 " 10 " AUTN_1), 0x6A86); /* RFU */
    CHECK_EQ_U(run_hex("00 88 00 85 22 10 " RAND_1 " 10 " AUTN_1), 0x6A86); /* MBMS is for the odd instruction */
    CHECK_EQ_U(run_hex("00 88 00 86 22 10 " RAND_1 " 10 " AUTN_1), 0x6A86);
    CHECK_EQ_U(run_hex("00 88 00 87 22 10 " RAND_1 " 10 " AUTN_1), 0x6A86);
    /* The odd instruction code: '001' is not a context of Table 7.1.2-2. */
    CHECK_EQ_U(run_hex("00 89 80 81 22 10 " RAND_1 " 10 " AUTN_1), 0x6A86);

    /* The data field has the lengths of its context and nothing else. */
    CHECK(urdos_fs_write(&ref_fs, tree.ust, 0u, (const uint8_t[]){ 0x00, 0x00, 0x00, 0x04, 0x20 }, 5u));
    CHECK_EQ_U(run_hex("00 88 00 81"), 0x6700);
    CHECK_EQ_U(run_hex("00 88 00 81 11 10 " RAND_1), 0x6700);
    CHECK_EQ_U(run_hex("00 88 00 80 22 10 " RAND_1 " 10 " AUTN_1), 0x6700);
    CHECK_EQ_U(run_hex("00 88 00 81 21 10 " RAND_1 " 0F 5219966E3C3EB9B9CCDF9A7D342507"), 0x6700);
    CHECK_EQ_U(run_hex("00 88 00 81 22 0F " RAND_1 " 11 " AUTN_1), 0x6700);
    CHECK_EQ_U(run_hex("00 88 00 81 22 0F " RAND_1 " 10 " AUTN_1), 0x6700); /* each length byte on its own */
    CHECK_EQ_U(run_hex("00 88 00 80 11 0F " RAND_1), 0x6700);
    CHECK_EQ_U(run_hex("00 88 00 81 22 11 " RAND_1 " 0F " AUTN_1), 0x6700);
    CHECK_EQ_U(run_hex("00 88 00 81 22 10 " RAND_1 " 11 " AUTN_1), 0x6700);
    CHECK_EQ_U(run_hex("00 88 00 81 23 10 " RAND_1 " 10 " AUTN_1 " 00"), 0x6700);
    CHECK_EQ_U(run_hex("00 88 00 81 01 10"), 0x6700);

    /* With the application PIN enabled it has to be verified in this card session. */
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_1, AUTN_1)), 0x6985);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_1, AUTN_1)), 0x6982);
    CHECK_EQ_U(run_hex(AUTH_GSM(RAND_1)), 0x6982);
    CHECK(urdos_fs_write(&ref_fs, tree.ust, 0u, no_gsm_context, sizeof(no_gsm_context)));
    CHECK_EQ_U(run_hex(AUTH_GSM(RAND_1)), 0x9864); /* whether the context exists is judged before the PIN */
    CHECK(urdos_fs_write(&ref_fs, tree.ust, 0u, (const uint8_t[]){ 0x00, 0x00, 0x00, 0x04, 0x20 }, 5u));
    CHECK_EQ_U(run_hex("00 20 00 81 08 39393939FFFFFFFF"), 0x9000); /* the second PIN is not the one asked for */
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_1, AUTN_1)), 0x6982);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(with_response(AUTH_3G(RAND_1, AUTN_1)), 0x9000);
    CHECK(data_is("DB 10 " RES_1 " 10 " CK_1 " 10 " IK_1 " 08 " KC_1));
    /* A wrong length is told before the PIN is asked for, a wrong MAC only after. */
    urdos_card_reset(&card);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 88 00 81 11 10 " RAND_1), 0x6700);
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_1, "5219966E3C3EB9B9CCDF9A7D34250732")), 0x6982);

    /* The ISIM: IMS AKA with its own key and RES length, never Kc; the other contexts of its table. */
    fresh();
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " ISIM), 0x9000);
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_2, ISIM_AUTN_2)), 0x612C);
    CHECK_EQ_U(RUN(0x00, 0xC0, 0x00, 0x00, 0x2C), 0x9000);
    CHECK(data_is("DB 08 " ISIM_RES_2 " 10 " ISIM_CK_2 " 10 " ISIM_IK_2));
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_2, AUTN_2)), 0x9862); /* a token made with the other application's key */
    CHECK_EQ_U(run_hex(AUTH_GSM(RAND_2)), 0x6A86);          /* "000 Reserved" */
    CHECK_EQ_U(run_hex("00 88 00 82 22 10 " RAND_2 " 10 " ISIM_AUTN_2), 0x9864); /* HTTP Digest */
    CHECK_EQ_U(run_hex("00 88 00 84 22 10 " RAND_2 " 10 " ISIM_AUTN_2), 0x9864); /* GBA */
    CHECK_EQ_U(run_hex("00 88 00 83 22 10 " RAND_2 " 10 " ISIM_AUTN_2), 0x6A86);
    /* Each application answers with its own key after the other was active. */
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(with_response(AUTH_3G(RAND_2, AUTN_2)), 0x9000);
    CHECK(data_is("DB 10 113257749DBEDBF8E6C5A0836A492C0F 10 " CK_2 " 10 " IK_2 " 08 0000000000000000"));

    /* An application without parameters, and one that is no network access application. */
    fresh_with(TEST_IMAGE_NO_KEYS);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_1, AUTN_1)), 0x6A88);
    CHECK_EQ_U(run_hex(AUTH_GSM(RAND_1)), 0x6A88);
    fresh_with(TEST_IMAGE_FOREIGN_APPLICATION);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " FOREIGN), 0x9000);
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_2, ISIM_AUTN_2)), 0x6985);
    /* A card without files. */
    urdos_card_init(&card, &urdos_build_features, NULL);
    urdos_card_power_on(&card);
    CHECK_EQ_U(run_hex(AUTH_3G(RAND_1, AUTN_1)), 0x6985);
    CHECK_EQ_U(run_hex("00 88 01 81 22 10 " RAND_1 " 10 " AUTN_1), 0x6A86);
}

void test_aka(void)
{
    test_algorithm_table();
    test_algorithm();
    test_objects();
    test_authenticate();
}
