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

/* UrdOS tests: the file system on a storage. TS 102 221 v18.4 clause 8. */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "urdos/access.h"
#include "urdos/bertlv.h"
#include "flash_model.h"
#include "support.h"

static test_storage small;
static urdos_fs fs;

static urdos_file_spec spec_of(uint8_t kind, uint16_t fid, urdos_node parent)
{
    urdos_file_spec spec;

    memset(&spec, 0, sizeof(spec));
    spec.kind = kind;
    spec.fid = fid;
    spec.parent = parent;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x2F06u;
    spec.arr_record = 1u;
    spec.size = 4u;
    spec.record_length = 4u;
    spec.record_count = 2u;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.link = URDOS_NODE_NONE;
    return spec;
}

static urdos_fs_error create(const urdos_file_spec *spec, urdos_node *node)
{
    return urdos_fs_create(&fs, spec, node);
}

static void test_format_and_mount(void)
{
    urdos_storage read_only;
    urdos_fs other;
    uint32_t size;

    /* Nothing, and storages too small for a header: refused, never read past. */
    CHECK_EQ_U(urdos_fs_mount(&fs, NULL), URDOS_FS_ERR_STORAGE);
    for (size = 0u; size < 32u; size++) {
        test_storage_reset(&small, size);
        CHECK_EQ_U(urdos_fs_mount(&fs, &small.api), URDOS_FS_ERR_STORAGE);
        CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 1u, 0u, 0u), URDOS_FS_ERR_PARAMETER);
    }
    /* A storage that holds something else. */
    test_storage_reset(&small, 4096u);
    CHECK_EQ_U(urdos_fs_mount(&fs, &small.api), URDOS_FS_ERR_FORMAT);
    CHECK(!fs.mounted);
    CHECK_EQ_U(urdos_fs_mf(&fs), URDOS_NODE_NONE);

    /* Tables that do not fit, and counts that are no count. */
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 0u, 0u, 0u), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 0xFFFFu, 0u, 0u), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 4u, 0xFFFFu, 0u), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 4u, URDOS_PIN_SLOTS + 1u, 0u), URDOS_FS_ERR_PARAMETER); /* one verification bit each */
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 128u, 0u, 0u), URDOS_FS_ERR_PARAMETER); /* 32 + 128 * 32 > 4096 */
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 127u, 0u, 0u), URDOS_FS_OK);

    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 4u, 2u, 0u), URDOS_FS_OK);
    CHECK(fs.mounted);
    CHECK_EQ_U(fs.node_count, 0);
    CHECK_EQ_U(urdos_fs_used(&fs), 32u + 4u * 32u + 2u * 16u);
    CHECK_EQ_U(urdos_fs_mf(&fs), URDOS_NODE_NONE);
    /* A second mount of the same storage sees the same thing. */
    CHECK_EQ_U(urdos_fs_mount(&other, &small.api), URDOS_FS_OK);
    CHECK_EQ_U(other.node_capacity, 4);
    CHECK_EQ_U(other.pin_capacity, 2);
    /*
     * The table has room for four nodes and holds none: what lies in the unused slots is no file.
     * The test storage is filled with 'A5', which would read as a node of an unknown kind.
     */
    {
        urdos_file_info info;
        urdos_pin_info pin;

        CHECK(!urdos_fs_info(&fs, 0u, &info));
        CHECK(!urdos_fs_info(&fs, 3u, &info));
        CHECK(!urdos_fs_pin_info(&fs, 0u, &pin));
        CHECK_EQ_U(urdos_fs_child(&fs, 0xA5A5u, 0xA5A5u), URDOS_NODE_NONE);
        CHECK_EQ_U(urdos_fs_next_adf(&fs, URDOS_NODE_NONE), URDOS_NODE_NONE);
    }

    /* Another version, and header fields that claim more than the storage has. */
    small.bytes[7] = 3u;
    CHECK_EQ_U(urdos_fs_mount(&other, &small.api), URDOS_FS_ERR_FORMAT);
    small.bytes[7] = 1u; /* the format before the object table */
    CHECK_EQ_U(urdos_fs_mount(&other, &small.api), URDOS_FS_ERR_FORMAT);
    small.bytes[7] = 2u;
    small.bytes[10] = 0x00u;
    small.bytes[11] = 0x05u; /* five nodes in a table of four */
    CHECK_EQ_U(urdos_fs_mount(&other, &small.api), URDOS_FS_ERR_FORMAT);
    small.bytes[11] = 0x00u;
    small.bytes[8] = 0x7Fu; /* a node table larger than the storage */
    CHECK_EQ_U(urdos_fs_mount(&other, &small.api), URDOS_FS_ERR_FORMAT);
    small.bytes[8] = 0x00u;
    small.bytes[12] = 0x01u; /* more content than the storage */
    CHECK_EQ_U(urdos_fs_mount(&other, &small.api), URDOS_FS_ERR_FORMAT);
    small.bytes[12] = 0x00u;
    CHECK_EQ_U(urdos_fs_mount(&other, &small.api), URDOS_FS_OK);

    /* A storage that cannot be written cannot be formatted, and a mounted one refuses creation cleanly. */
    read_only = small.api;
    read_only.write = NULL;
    CHECK_EQ_U(urdos_fs_format(&other, &read_only, 4u, 2u, 0u), URDOS_FS_ERR_STORAGE);
    CHECK_EQ_U(urdos_fs_mount(&other, &read_only), URDOS_FS_OK);
    {
        urdos_file_spec mf = spec_of(URDOS_FILE_MF, 0u, URDOS_NODE_NONE);

        CHECK_EQ_U(urdos_fs_create(&other, &mf, NULL), URDOS_FS_ERR_STORAGE);
        CHECK_EQ_U(other.node_count, 0);
    }
}

static void test_create_rules(void)
{
    static const uint8_t name[] = { 0xA0, 0x00, 0x00, 0x00, 0x87 };
    static const uint8_t long_name[17] = { 0xA0 };
    static const uint8_t refs[9] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0A };
    urdos_file_spec spec;
    urdos_file_info info;
    urdos_node mf;
    urdos_node df;
    urdos_node ef;
    urdos_node adf;
    urdos_node node;

    test_storage_reset(&small, 4096u);
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 24u, 2u, 0u), URDOS_FS_OK);

    /* Nothing exists before the MF, and the MF has no parent. */
    spec = spec_of(URDOS_FILE_DF, 0x7F10u, 0u);
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARENT);
    spec = spec_of(URDOS_FILE_MF, 0u, 0u);
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARENT);
    spec = spec_of(URDOS_FILE_MF, 0x1234u, URDOS_NODE_NONE);
    CHECK_EQ_U(create(&spec, &mf), URDOS_FS_OK);
    CHECK_EQ_U(mf, 0);
    CHECK(urdos_fs_info(&fs, mf, &info));
    CHECK_EQ_U(info.fid, 0x3F00); /* whatever was asked for */
    CHECK_EQ_U(info.parent, URDOS_NODE_NONE);
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARENT); /* one MF */

    /* Kinds that are no file. */
    spec = spec_of(URDOS_FILE_NONE, 0x2F00u, mf);
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec = spec_of(URDOS_FILE_EF_BER_TLV + 1u, 0x2F00u, mf);
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);

    /* Identifiers no stored file may have (clause 8.3 and 8.6). */
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x0000u, mf);
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.fid = 0x3F00u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.fid = 0x7FFFu;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);

    spec = spec_of(URDOS_FILE_DF, 0x7F10u, mf);
    CHECK_EQ_U(create(&spec, &df), URDOS_FS_OK);
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x2F05u, mf);
    CHECK_EQ_U(create(&spec, &ef), URDOS_FS_OK);
    /* No two files under the same parent with the same identifier; another parent is another matter. */
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_DUPLICATE_FID);
    spec.kind = URDOS_FILE_DF;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_DUPLICATE_FID);
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x2F05u, df);
    CHECK_EQ_U(create(&spec, &node), URDOS_FS_OK);
    /* A file hangs under a directory. */
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x4F01u, ef);
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARENT);
    spec.parent = 99u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARENT);

    /* SFI: 1 to 30, and no two files under one parent with the same one. */
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x6F21u, df);
    spec.sfi_mode = URDOS_SFI_EXPLICIT;
    spec.sfi = 0u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.sfi = 31u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.sfi_mode = 3u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.sfi_mode = URDOS_SFI_EXPLICIT;
    spec.sfi = 7u;
    CHECK_EQ_U(create(&spec, &node), URDOS_FS_OK);
    CHECK_EQ_U(urdos_fs_child_by_sfi(&fs, df, 7u), node);
    spec.fid = 0x6F22u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_DUPLICATE_SFI);
    /* '6F07' carries SFI 7 in its five low bits. */
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x6F07u, df);
    spec.sfi_mode = URDOS_SFI_FROM_FID;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_DUPLICATE_SFI);
    spec.sfi_mode = URDOS_SFI_NONE;
    CHECK_EQ_U(create(&spec, &node), URDOS_FS_OK);
    CHECK(urdos_fs_info(&fs, node, &info));
    CHECK_EQ_U(urdos_fs_sfi(&info), 0);
    /* Low bits 0 and 31 are no SFI: such a file has none, and two of them do not collide. */
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x6F20u, df);
    spec.sfi_mode = URDOS_SFI_FROM_FID;
    CHECK_EQ_U(create(&spec, &node), URDOS_FS_OK);
    CHECK(urdos_fs_info(&fs, node, &info));
    CHECK_EQ_U(urdos_fs_sfi(&info), 0);
    spec.fid = 0x6F40u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_OK);
    spec.fid = 0x6F3Fu;
    CHECK_EQ_U(create(&spec, &node), URDOS_FS_OK);
    CHECK(urdos_fs_info(&fs, node, &info));
    CHECK_EQ_U(urdos_fs_sfi(&info), 0);
    spec.fid = 0x6F2Bu;
    CHECK_EQ_U(create(&spec, &node), URDOS_FS_OK);
    CHECK(urdos_fs_info(&fs, node, &info));
    CHECK_EQ_U(urdos_fs_sfi(&info), 0x0B);
    CHECK_EQ_U(urdos_fs_child_by_sfi(&fs, df, 0x0Bu), node);
    CHECK_EQ_U(urdos_fs_child_by_sfi(&fs, df, 0u), URDOS_NODE_NONE);
    CHECK_EQ_U(urdos_fs_child_by_sfi(&fs, df, 31u), URDOS_NODE_NONE);
    CHECK_EQ_U(urdos_fs_child_by_sfi(&fs, mf, 0x0Bu), URDOS_NODE_NONE);

    /* Sizes, clauses 8.2.2.2 and 8.2.2.3. */
    /* A transparent EF of size 0 is taken (TS 102 222 v17.1 clause 6.10.2.1), one of 65536 octets is not. */
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x6FA7u, df);
    spec.size = 0u;
    CHECK_EQ_U(create(&spec, &node), URDOS_FS_OK);
    CHECK(urdos_fs_info(&fs, node, &info) && info.size == 0u);
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x6F30u, df);
    spec.size = 0x10000u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec = spec_of(URDOS_FILE_EF_LINEAR_FIXED, 0x6F30u, df);
    spec.record_length = 0u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.record_length = 256u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.record_length = 4u;
    spec.record_count = 0u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.record_count = 255u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.record_count = 2u;
    spec.record_length = 255u;
    CHECK_EQ_U(create(&spec, &node), URDOS_FS_OK);
    CHECK(urdos_fs_info(&fs, node, &info));
    CHECK_EQ_U(info.size, 510);
    spec = spec_of(URDOS_FILE_EF_CYCLIC, 0x6F31u, df);
    spec.record_length = 255u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER); /* a cyclic record is at most 254 bytes */
    spec.record_length = 254u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_OK);

    /* An ADF: under the MF, named, the name unique in the card. */
    spec = spec_of(URDOS_FILE_ADF, 0x7FD0u, df);
    spec.df_name = name;
    spec.df_name_len = sizeof(name);
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARENT);
    spec.parent = mf;
    spec.df_name_len = 0u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.df_name = long_name;
    spec.df_name_len = 17u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.df_name = name;
    spec.df_name_len = sizeof(name);
    CHECK_EQ_U(create(&spec, &adf), URDOS_FS_OK);
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_DUPLICATE_NAME);
    CHECK(urdos_fs_info(&fs, adf, &info));
    CHECK_EQ_U(info.fid, 0); /* the identifier asked for is not kept */
    CHECK_EQ_U(urdos_fs_child(&fs, mf, 0x7FD0u), URDOS_NODE_NONE);
    CHECK_EQ_U(urdos_fs_child(&fs, mf, 0x0000u), URDOS_NODE_NONE);
    /* A DF or the MF has no name. */
    spec = spec_of(URDOS_FILE_DF, 0x7F20u, mf);
    spec.df_name = name;
    spec.df_name_len = sizeof(name);
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    /* Key references of a directory: as many as the PIN status byte has bits. */
    spec = spec_of(URDOS_FILE_DF, 0x7F20u, mf);
    spec.pin_refs = refs;
    spec.pin_ref_count = 9u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.pin_refs = NULL;
    spec.pin_ref_count = 1u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    /* '00' is no key reference. The universal PIN is one (TS 102 221 v18.4 clause 9.4.1). */
    spec.pin_refs = (const uint8_t[]){ 0x00 };
    spec.pin_ref_count = 1u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec.pin_refs = (const uint8_t[]){ 0x01, 0x11 };
    spec.pin_ref_count = 2u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_OK);
    spec.fid = 0x7F21u;
    spec.pin_refs = (const uint8_t[]){ 0x00 };
    spec.pin_ref_count = 1u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_PARAMETER);

    /* Links: to an EF only; a link to a link shares the first file's content. */
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x6F50u, adf);
    spec.link = df;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_LINK);
    spec.link = 99u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_LINK);
    /* C5: a DF link names a DF (TCA v3.4.1 clause 8.3.5, "linked ADFs/DFs"); not an EF, and no ADF is one. */
    spec = spec_of(URDOS_FILE_DF, 0x5F50u, adf);
    spec.link = ef;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_LINK);
    spec.link = df;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_OK);
}

static void test_links_and_content(void)
{
    urdos_file_info info;
    urdos_file_spec spec;
    urdos_node second;
    uint8_t bytes[8];

    test_image_build();
    /* The linked FDN: its own identifier, parent, SFI and access rule; structure and content of the USIM's. */
    CHECK(urdos_fs_info(&ref_fs, tree.telecom_fdn_link, &info));
    CHECK_EQ_U(info.fid, 0x6F3B);
    CHECK_EQ_U(info.parent, tree.telecom);
    CHECK_EQ_U(info.kind, URDOS_FILE_EF_LINEAR_FIXED);
    CHECK_EQ_U(info.record_length, 5);
    CHECK_EQ_U(info.record_count, 2);
    CHECK_EQ_U(info.size, 10);
    CHECK_EQ_U(info.arr_fid, 0x6F06);
    CHECK_EQ_U(info.arr_record, 2);
    CHECK_EQ_U(info.flags, URDOS_FILE_LINK | URDOS_FILE_SHAREABLE);
    CHECK_EQ_U(urdos_fs_sfi(&info), 0);
    CHECK(urdos_fs_read_record(&ref_fs, tree.telecom_fdn_link, 2u, bytes));
    CHECK(memcmp(bytes, "\x22\x22\x22\x22\x22", 5u) == 0);
    /* A write through either name is seen through the other. */
    CHECK(urdos_fs_write(&ref_fs, tree.telecom_fdn_link, 5u, (const uint8_t *)"\x33\x33\x33\x33\x33", 5u));
    CHECK(urdos_fs_read_record(&ref_fs, tree.fdn, 2u, bytes));
    CHECK(memcmp(bytes, "\x33\x33\x33\x33\x33", 5u) == 0);
    /* A link to the link ends at the file that owns the content, and takes no room. */
    spec = spec_of(URDOS_FILE_EF_LINEAR_FIXED, 0x4F3Bu, tree.phonebook);
    spec.link = tree.telecom_fdn_link;
    {
        uint32_t used = urdos_fs_used(&ref_fs);

        CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &second), URDOS_FS_OK);
        CHECK_EQ_U(urdos_fs_used(&ref_fs), used);
    }
    CHECK(urdos_fs_info(&ref_fs, second, &info));
    CHECK_EQ_U(info.link, tree.fdn);
    CHECK(urdos_fs_read_record(&ref_fs, second, 1u, bytes));
    CHECK(memcmp(bytes, "\x11\x11\x11\x11\x11", 5u) == 0);

    /* Content: nothing outside the file, in either direction. */
    CHECK(urdos_fs_read(&ref_fs, tree.iccid, 0u, bytes, 8u));
    CHECK(urdos_fs_read(&ref_fs, tree.iccid, 9u, bytes, 1u));
    CHECK(!urdos_fs_read(&ref_fs, tree.iccid, 10u, bytes, 1u));
    CHECK(!urdos_fs_read(&ref_fs, tree.iccid, 9u, bytes, 2u));
    CHECK(!urdos_fs_read(&ref_fs, tree.iccid, 0xFFFFFFFFu, bytes, 2u));
    CHECK(!urdos_fs_write(&ref_fs, tree.iccid, 9u, bytes, 2u));
    CHECK(!urdos_fs_read(&ref_fs, tree.mf, 0u, bytes, 1u)); /* a directory has no content to read */
    CHECK(!urdos_fs_read(&ref_fs, 999u, 0u, bytes, 1u));
    CHECK(!urdos_fs_read_record(&ref_fs, tree.lf, 0u, bytes));
    CHECK(!urdos_fs_read_record(&ref_fs, tree.fdn, 3u, bytes));
    CHECK(!urdos_fs_read_record(&ref_fs, tree.iccid, 1u, bytes)); /* not a record file */
    /* A fresh file is filled with 'FF'. */
    {
        urdos_node fresh_file;

        spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x4F78u, tree.phonebook);
        spec.size = 8u;
        CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &fresh_file), URDOS_FS_OK);
        CHECK(urdos_fs_read(&ref_fs, fresh_file, 0u, bytes, 8u));
        CHECK(memcmp(bytes, "\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF", 8u) == 0);
    }

    /* A storage that stops writing: creation fails and the file does not exist. */
    {
        uint16_t count = ref_fs.node_count;

        spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x4F77u, tree.phonebook);
        test_store.refuse_writes = true;
        CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, NULL), URDOS_FS_ERR_STORAGE);
        test_store.refuse_writes = false;
        CHECK_EQ_U(ref_fs.node_count, count);
        CHECK_EQ_U(urdos_fs_child(&ref_fs, tree.phonebook, 0x4F77u), URDOS_NODE_NONE);
    }
}

static void test_full(void)
{
    urdos_file_spec spec;
    urdos_pin_info pin;
    urdos_node mf;

    /* Room for three nodes and 40 bytes of content. */
    test_storage_reset(&small, 32u + 3u * 32u + 16u + 40u);
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 3u, 1u, 0u), URDOS_FS_OK);
    spec = spec_of(URDOS_FILE_MF, 0u, URDOS_NODE_NONE);
    CHECK_EQ_U(create(&spec, &mf), URDOS_FS_OK); /* two bytes of directory data */
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x2F01u, mf);
    spec.size = 39u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_FULL);
    spec.size = 38u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_OK);
    spec.fid = 0x2F02u;
    spec.size = 1u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_FULL); /* no content room */
    spec.link = 1u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_OK); /* a link needs none */
    spec.fid = 0x2F03u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_FULL); /* no node */

    memset(&pin, 0, sizeof(pin));
    pin.kind = URDOS_SECRET_PIN;
    pin.key_ref = 0x01u;
    pin.context = mf;
    pin.tries_max = 3u;
    pin.tries_left = 3u;
    CHECK_EQ_U(urdos_fs_pin_create(&fs, &pin), URDOS_FS_OK);
    pin.key_ref = 0x0Au;
    CHECK_EQ_U(urdos_fs_pin_create(&fs, &pin), URDOS_FS_ERR_FULL);
}

static void test_directories_and_pins(void)
{
    uint8_t bytes[URDOS_DF_NAME_MAX];
    urdos_pin_info pin;
    urdos_pin index;

    test_image_build();
    /* Applications in the order of their creation, in both directions. */
    CHECK_EQ_U(urdos_fs_next_adf(&ref_fs, URDOS_NODE_NONE), tree.usim);
    CHECK_EQ_U(urdos_fs_next_adf(&ref_fs, tree.usim), tree.isim);
    CHECK_EQ_U(urdos_fs_next_adf(&ref_fs, tree.isim), URDOS_NODE_NONE);
    CHECK_EQ_U(urdos_fs_previous_adf(&ref_fs, URDOS_NODE_NONE), tree.isim);
    CHECK_EQ_U(urdos_fs_previous_adf(&ref_fs, tree.isim), tree.usim);
    CHECK_EQ_U(urdos_fs_previous_adf(&ref_fs, tree.usim), URDOS_NODE_NONE);
    CHECK_EQ_U(urdos_fs_df_name(&ref_fs, tree.usim, bytes), 12);
    CHECK_EQ_U(bytes[6], 0x02);
    CHECK_EQ_U(urdos_fs_df_name(&ref_fs, tree.mf, bytes), 0);
    CHECK_EQ_U(urdos_fs_df_name(&ref_fs, tree.iccid, bytes), 0);
    CHECK_EQ_U(urdos_fs_pin_refs(&ref_fs, tree.mf, bytes), 3);
    CHECK_EQ_U(bytes[2], 0x0B);
    CHECK_EQ_U(urdos_fs_pin_refs(&ref_fs, tree.usim, bytes), 4);
    CHECK_EQ_U(bytes[0], 0x81);
    CHECK_EQ_U(urdos_fs_pin_refs(&ref_fs, tree.imsi, bytes), 0);

    /* A key reference means the PIN of that directory, else of the nearest one above (clauses 9.4.2 and 9.4.3). */
    index = urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PIN, 0x81u, tree.usim);
    CHECK(urdos_fs_pin_info(&ref_fs, index, &pin));
    CHECK_EQ_U(pin.context, tree.usim);
    CHECK_EQ_U(pin.flags & URDOS_PIN_ENABLED, URDOS_PIN_ENABLED);
    CHECK_EQ_U(pin.value[0], 0x39);
    index = urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PIN, 0x81u, tree.gsm_access);
    CHECK(urdos_fs_pin_info(&ref_fs, index, &pin));
    CHECK_EQ_U(pin.context, tree.usim);
    index = urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PIN, 0x81u, tree.isim);
    CHECK(urdos_fs_pin_info(&ref_fs, index, &pin));
    CHECK_EQ_U(pin.context, tree.isim);
    CHECK_EQ_U(pin.flags & URDOS_PIN_ENABLED, 0);
    CHECK_EQ_U(urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PIN, 0x81u, tree.mf), URDOS_PIN_NONE);
    CHECK_EQ_U(urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PIN, 0x81u, tree.phonebook), URDOS_PIN_NONE);
    index = urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PIN, 0x01u, tree.gsm_access);
    CHECK(urdos_fs_pin_info(&ref_fs, index, &pin));
    CHECK_EQ_U(pin.context, tree.mf);
    CHECK_EQ_U(pin.unblock_ref, 0x01);
    CHECK(urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PUK, 0x81u, tree.gsm_access) != URDOS_PIN_NONE);
    CHECK_EQ_U(urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PUK, 0x81u, tree.isim), URDOS_PIN_NONE);
    CHECK_EQ_U(urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PIN, 0x01u, tree.imsi), URDOS_PIN_NONE); /* asked from a file */
    CHECK_EQ_U(urdos_fs_pin_find(&ref_fs, URDOS_SECRET_PIN, 0x01u, 999u), URDOS_PIN_NONE);
    CHECK(!urdos_fs_pin_info(&ref_fs, 99u, &pin));

    /* What is no PIN is not stored as one. */
    memset(&pin, 0, sizeof(pin));
    pin.kind = URDOS_SECRET_PIN;
    pin.key_ref = 0x02u;
    pin.context = tree.mf;
    pin.tries_max = 3u;
    pin.tries_left = 4u;
    CHECK_EQ_U(urdos_fs_pin_create(&ref_fs, &pin), URDOS_FS_ERR_PARAMETER);
    pin.tries_left = 3u;
    pin.tries_max = 16u;
    CHECK_EQ_U(urdos_fs_pin_create(&ref_fs, &pin), URDOS_FS_ERR_PARAMETER);
    pin.tries_max = 0u;
    CHECK_EQ_U(urdos_fs_pin_create(&ref_fs, &pin), URDOS_FS_ERR_PARAMETER);
    pin.tries_max = 3u;
    pin.key_ref = 0u;
    CHECK_EQ_U(urdos_fs_pin_create(&ref_fs, &pin), URDOS_FS_ERR_PARAMETER);
    /* The universal PIN belongs to no application: a PIN of the MF only, and no PUK by its number. */
    pin.key_ref = URDOS_KEY_REF_UNIVERSAL_PIN;
    pin.context = tree.usim;
    CHECK_EQ_U(urdos_fs_pin_create(&ref_fs, &pin), URDOS_FS_ERR_PARAMETER);
    pin.context = tree.mf;
    pin.kind = URDOS_SECRET_PUK;
    CHECK_EQ_U(urdos_fs_pin_create(&ref_fs, &pin), URDOS_FS_ERR_PARAMETER);
    pin.kind = URDOS_SECRET_PIN;
    pin.key_ref = 0x02u;
    pin.kind = 3u;
    CHECK_EQ_U(urdos_fs_pin_create(&ref_fs, &pin), URDOS_FS_ERR_PARAMETER);
    pin.kind = URDOS_SECRET_PIN;
    pin.context = tree.imsi;
    CHECK_EQ_U(urdos_fs_pin_create(&ref_fs, &pin), URDOS_FS_ERR_PARENT);
    pin.context = tree.mf;
    pin.key_ref = 0x01u;
    CHECK_EQ_U(urdos_fs_pin_create(&ref_fs, &pin), URDOS_FS_ERR_DUPLICATE_FID);
    pin.key_ref = 0x02u;
    CHECK_EQ_U(urdos_fs_pin_create(&ref_fs, &pin), URDOS_FS_OK);
}

static void test_access_rule_file(void)
{
    test_image_build();
    /* Clause 9.2.7. An EF: its directory first, then upwards until an ADF or the MF has been searched. */
    CHECK_EQ_U(urdos_access_arr(&ref_fs, tree.imsi), tree.usim_arr);
    CHECK_EQ_U(urdos_access_arr(&ref_fs, tree.kc), tree.usim_arr);   /* '6F06' is not in DF '5F3B'; found in the ADF */
    CHECK_EQ_U(urdos_access_arr(&ref_fs, tree.iccid), tree.arr);
    CHECK_EQ_U(urdos_access_arr(&ref_fs, tree.pbr), tree.telecom_arr); /* from the phone book up to DF.TELECOM */
    CHECK_EQ_U(urdos_access_arr(&ref_fs, tree.telecom_arr), tree.arr); /* '2F06': not in DF.TELECOM, found in the MF */
    /* The ISIM's file names '2F06', which is not in the ADF; the search stops at the ADF. */
    CHECK_EQ_U(urdos_access_arr(&ref_fs, tree.isim_ef), URDOS_NODE_NONE);
    /* A DF: from its parent upwards. */
    CHECK_EQ_U(urdos_access_arr(&ref_fs, tree.gsm_access), tree.usim_arr);
    CHECK_EQ_U(urdos_access_arr(&ref_fs, tree.telecom), tree.arr);
    /* The MF and an ADF: under the MF. */
    CHECK_EQ_U(urdos_access_arr(&ref_fs, tree.mf), tree.arr);
    CHECK_EQ_U(urdos_access_arr(&ref_fs, tree.usim), tree.arr);
    CHECK_EQ_U(urdos_access_arr(&ref_fs, 999u), URDOS_NODE_NONE);
}

/* ---- deletion, resizing and compaction (TS 102 222 v17.1 clauses 6.4 and 6.10, choices 228 to 232) ---- */

/* A file's whole content, through the file system's own read. */
static uint32_t content_of(urdos_node node, uint8_t *into, uint32_t cap)
{
    urdos_file_info info;

    if (!urdos_fs_info(&fs, node, &info) || info.size > cap || !urdos_fs_read(&fs, node, 0u, into, info.size)) {
        return 0xFFFFFFFFu;
    }
    return info.size;
}

static bool content_is(urdos_node node, const uint8_t *want, uint32_t len)
{
    uint8_t got[128];

    return content_of(node, got, sizeof(got)) == len && memcmp(got, want, len) == 0;
}

/*
 * Octets of the content region: every one of them 'FF' from `from` to `to` (a freed body, or what a compaction left).
 * 'FF' and not '00' since it is what storage that was never written holds, so that on a slice of the store a
 * wiped stretch takes no page.
 */
static bool wiped(uint32_t from, uint32_t to)
{
    uint32_t i;

    for (i = from; i < to; i++) {
        if (small.bytes[fs.data_start + i] != 0xFFu) {
            return false;
        }
    }
    return true;
}

/*
 * The compaction asked for by the owner of the storage (the owner of a slice gives the pages of the tail back):
 * the gap a deletion left is closed, the bodies above it moved down with their content, what they left wiped, and the
 * room the same as before, now all of it at the end.
 */
static void test_compact_asked(void)
{
    static const uint8_t ones[10] = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 };
    static const uint8_t threes[10] = { 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33 };
    urdos_file_spec spec;
    urdos_file_info info;
    urdos_node mf;
    urdos_node a;
    urdos_node b;
    urdos_node c;
    uint32_t c_body;

    test_storage_reset(&small, 32u + 8u * 32u + 2u * 16u + 60u);
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 8u, 2u, 0u), URDOS_FS_OK);
    spec = spec_of(URDOS_FILE_MF, 0u, URDOS_NODE_NONE);
    CHECK_EQ_U(create(&spec, &mf), URDOS_FS_OK);
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x2F01u, mf);
    spec.size = 10u;
    CHECK_EQ_U(create(&spec, &a), URDOS_FS_OK);
    spec.fid = 0x2F02u;
    CHECK_EQ_U(create(&spec, &b), URDOS_FS_OK);
    spec.fid = 0x2F03u;
    CHECK_EQ_U(create(&spec, &c), URDOS_FS_OK);
    CHECK(urdos_fs_write(&fs, a, 0u, ones, 10u) && urdos_fs_write(&fs, c, 0u, threes, 10u));
    /* Nothing to close: as it was. */
    CHECK_EQ_U(urdos_fs_compact(&fs), URDOS_FS_OK);
    CHECK_EQ_U(fs.data_used, 32u);
    CHECK(urdos_fs_info(&fs, c, &info));
    c_body = info.body;
    CHECK_EQ_U(c_body, 22u);

    CHECK_EQ_U(urdos_fs_delete(&fs, b), URDOS_FS_OK);
    /* A deletion leaves the gap and the end where they were. */
    CHECK_EQ_U(fs.data_used, 32u);
    CHECK_EQ_U(urdos_fs_room(&fs), 38u);
    CHECK_EQ_U(urdos_fs_compact(&fs), URDOS_FS_OK);
    CHECK_EQ_U(fs.data_used, 22u);
    CHECK_EQ_U(urdos_fs_room(&fs), 38u);
    CHECK(urdos_fs_info(&fs, c, &info));
    CHECK_EQ_U(info.body, 12u);
    CHECK(content_is(a, ones, 10u) && content_is(c, threes, 10u));
    CHECK(wiped(22u, 32u));
    /* And what the file system has in RAM is what a mount reads. */
    CHECK_EQ_U(urdos_fs_mount(&fs, &small.api), URDOS_FS_OK);
    CHECK_EQ_U(fs.data_used, 22u);
    CHECK(content_is(a, ones, 10u) && content_is(c, threes, 10u));
    /* A second one finds nothing to do. */
    CHECK_EQ_U(urdos_fs_compact(&fs), URDOS_FS_OK);
    CHECK_EQ_U(fs.data_used, 22u);
}

static void test_delete_and_resize(void)
{
    static const uint8_t ones[10] = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 };
    static const uint8_t threes[10] = { 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33 };
    uint8_t want[64];
    urdos_file_spec spec;
    urdos_file_info info;
    urdos_pin_info pin;
    urdos_node mf;
    urdos_node a;
    urdos_node b;
    urdos_node c;
    urdos_node d;
    urdos_node e;
    urdos_node link;
    urdos_node df;
    urdos_node inner;
    uint32_t b_body;

    /* Room for 8 nodes, 2 PINs, no object, and 60 octets of content. */
    test_storage_reset(&small, 32u + 8u * 32u + 2u * 16u + 60u);
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 8u, 2u, 0u), URDOS_FS_OK);
    spec = spec_of(URDOS_FILE_MF, 0u, URDOS_NODE_NONE);
    CHECK_EQ_U(create(&spec, &mf), URDOS_FS_OK); /* 2 octets of directory data */
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x2F01u, mf);
    spec.size = 10u;
    CHECK_EQ_U(create(&spec, &a), URDOS_FS_OK);
    spec.fid = 0x2F02u;
    CHECK_EQ_U(create(&spec, &b), URDOS_FS_OK);
    spec.fid = 0x2F03u;
    CHECK_EQ_U(create(&spec, &c), URDOS_FS_OK);
    memset(want, 0x22, 10u);
    CHECK(urdos_fs_write(&fs, a, 0u, ones, 10u) && urdos_fs_write(&fs, b, 0u, want, 10u) && urdos_fs_write(&fs, c, 0u, threes, 10u));
    CHECK_EQ_U(urdos_fs_room(&fs), 28u);

    /* Deleted: its node is free and its body wiped, the others as they were (clause 6.4.1). */
    CHECK(urdos_fs_info(&fs, b, &info));
    b_body = info.body;
    CHECK_EQ_U(urdos_fs_delete(&fs, b), URDOS_FS_OK);
    CHECK(!urdos_fs_info(&fs, b, &info) && urdos_fs_child(&fs, mf, 0x2F02u) == URDOS_NODE_NONE);
    CHECK(wiped(b_body, b_body + 10u));
    CHECK(content_is(a, ones, 10u) && content_is(c, threes, 10u));
    CHECK_EQ_U(urdos_fs_room(&fs), 38u);
    CHECK_EQ_U(urdos_fs_delete(&fs, b), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_fs_delete(&fs, mf), URDOS_FS_ERR_PARENT);

    /* A file of 30 does not fit after the end (28 left) but does after a compaction; it takes the freed node. */
    spec.fid = 0x2F04u;
    spec.size = 30u;
    CHECK_EQ_U(create(&spec, &d), URDOS_FS_OK);
    CHECK_EQ_U(d, b);
    CHECK(content_is(a, ones, 10u) && content_is(c, threes, 10u));
    memset(want, 0xFF, 30u);
    CHECK(content_is(d, want, 30u));
    CHECK_EQ_U(fs.data_used, 52u);
    CHECK_EQ_U(urdos_fs_room(&fs), 8u);
    spec.fid = 0x2F05u;
    spec.size = 9u;
    CHECK_EQ_U(create(&spec, NULL), URDOS_FS_ERR_FULL);

    /* Shrunk: the octets kept unchanged, the rest wiped (clause 6.10.1). */
    CHECK(urdos_fs_info(&fs, a, &info));
    CHECK_EQ_U(urdos_fs_resize(&fs, a, 4u), URDOS_FS_OK);
    CHECK(content_is(a, ones, 4u) && wiped(info.body + 4u, info.body + 10u));
    CHECK_EQ_U(urdos_fs_room(&fs), 14u);
    /* Grown where it is not the last body: moved after a compaction, its octets kept, the new ones 'FF'. */
    CHECK_EQ_U(urdos_fs_resize(&fs, c, 24u), URDOS_FS_OK);
    memcpy(want, threes, 10u);
    memset(&want[10], 0xFF, 14u);
    CHECK(content_is(c, want, 24u) && content_is(a, ones, 4u));
    memset(want, 0xFF, 30u);
    CHECK(content_is(d, want, 30u));
    CHECK_EQ_U(urdos_fs_room(&fs), 0u);
    CHECK_EQ_U(urdos_fs_resize(&fs, a, 5u), URDOS_FS_ERR_FULL);
    CHECK(content_is(a, ones, 4u));
    /* To nothing: "exactly as if the EF was created with a size set to '00'" (clause 6.10.2.1), and back. */
    CHECK_EQ_U(urdos_fs_resize(&fs, a, 0u), URDOS_FS_OK);
    CHECK(content_is(a, want, 0u));
    CHECK_EQ_U(urdos_fs_resize(&fs, a, 2u), URDOS_FS_OK);
    CHECK(content_is(a, want, 2u));

    /* A linear fixed file by whole records, at least one; a cyclic one not at all. */
    CHECK_EQ_U(urdos_fs_delete(&fs, d), URDOS_FS_OK);
    spec = spec_of(URDOS_FILE_EF_LINEAR_FIXED, 0x6F3Bu, mf);
    spec.record_length = 3u;
    spec.record_count = 4u;
    CHECK_EQ_U(create(&spec, &e), URDOS_FS_OK);
    CHECK(urdos_fs_write_record(&fs, e, 1u, (const uint8_t *)"\x01\x02\x03") && urdos_fs_write_record(&fs, e, 2u, (const uint8_t *)"\x04\x05\x06"));
    CHECK_EQ_U(urdos_fs_resize(&fs, e, 7u), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_fs_resize(&fs, e, 0u), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_fs_resize(&fs, e, 6u), URDOS_FS_OK);
    CHECK(urdos_fs_info(&fs, e, &info) && info.record_count == 2u);
    CHECK_EQ_U(urdos_fs_resize(&fs, e, 15u), URDOS_FS_OK);
    CHECK(urdos_fs_info(&fs, e, &info) && info.record_count == 5u);
    CHECK(content_is(e, (const uint8_t *)"\x01\x02\x03\x04\x05\x06\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF", 15u));
    spec = spec_of(URDOS_FILE_EF_CYCLIC, 0x6F3Cu, mf);
    CHECK_EQ_U(create(&spec, &d), URDOS_FS_OK);
    CHECK_EQ_U(urdos_fs_resize(&fs, d, 4u), URDOS_FS_ERR_PARAMETER);
    CHECK_EQ_U(urdos_fs_delete(&fs, d), URDOS_FS_OK);

    /* A file a link names is not deleted while the link is there; the link alone is. */
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x2F06u, mf);
    spec.link = c;
    CHECK_EQ_U(create(&spec, &link), URDOS_FS_OK);
    CHECK(urdos_fs_linked_into(&fs, c));
    CHECK_EQ_U(urdos_fs_delete(&fs, c), URDOS_FS_ERR_LINK);
    CHECK_EQ_U(urdos_fs_delete(&fs, link), URDOS_FS_OK);
    CHECK(!urdos_fs_linked_into(&fs, c) && urdos_fs_info(&fs, c, &info) && info.size == 24u);

    /* A directory goes with its tree and the PINs of its context. */
    spec = spec_of(URDOS_FILE_DF, 0x7F10u, mf);
    CHECK_EQ_U(create(&spec, &df), URDOS_FS_OK);
    spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x6F01u, df);
    spec.size = 2u;
    CHECK_EQ_U(create(&spec, &inner), URDOS_FS_OK);
    CHECK(urdos_fs_in_tree(&fs, inner, df) && !urdos_fs_in_tree(&fs, c, df) && urdos_fs_in_tree(&fs, df, df));
    memset(&pin, 0, sizeof(pin));
    pin.kind = URDOS_SECRET_PIN;
    pin.key_ref = 0x01u;
    pin.context = df;
    pin.tries_max = 3u;
    pin.tries_left = 3u;
    CHECK_EQ_U(urdos_fs_pin_create(&fs, &pin), URDOS_FS_OK);
    pin.context = mf;
    CHECK_EQ_U(urdos_fs_pin_create(&fs, &pin), URDOS_FS_OK);
    CHECK_EQ_U(urdos_fs_delete(&fs, df), URDOS_FS_OK);
    CHECK(!urdos_fs_info(&fs, df, &info) && !urdos_fs_info(&fs, inner, &info));
    CHECK(!urdos_fs_pin_info(&fs, 0u, &pin) && urdos_fs_pin_info(&fs, 1u, &pin) && pin.context == mf);
    /* The freed PIN slot is taken again. */
    pin.key_ref = 0x0Au;
    CHECK_EQ_U(urdos_fs_pin_create(&fs, &pin), URDOS_FS_OK);
    CHECK(urdos_fs_pin_info(&fs, 0u, &pin) && pin.key_ref == 0x0Au);
    CHECK(content_is(a, want, 2u));
}

/* A running digest of every live file (place, kind, size, content) and object (kind, owner, content) of ref_fs. */
static uint32_t fs_digest(void)
{
    uint32_t h = 2166136261u;
    urdos_file_info info;
    urdos_object_info object;
    uint8_t chunk[64];
    uint32_t i;

#define MIX(byte) (h = (h ^ (uint8_t)(byte)) * 16777619u)
    for (i = 0u; i < ref_fs.node_count; i++) {
        uint32_t at;

        if (!urdos_fs_info(&ref_fs, (urdos_node)i, &info)) {
            continue;
        }
        MIX(i);
        MIX(info.kind);
        MIX(info.fid >> 8);
        MIX(info.fid);
        MIX(info.parent);
        MIX(info.size >> 8);
        MIX(info.size);
        MIX(info.record_count);
        for (at = 0u; urdos_fs_is_ef(info.kind) && info.kind != URDOS_FILE_EF_BER_TLV && at < info.size; at += sizeof(chunk)) {
            uint32_t n = (info.size - at > sizeof(chunk)) ? (uint32_t)sizeof(chunk) : info.size - at;
            uint32_t j;

            if (!urdos_fs_read(&ref_fs, (urdos_node)i, at, chunk, n)) {
                return 0u;
            }
            for (j = 0u; j < n; j++) {
                MIX(chunk[j]);
            }
        }
    }
    for (i = 0u; i < ref_fs.object_count; i++) {
        uint32_t j;

        if (!urdos_fs_object_info(&ref_fs, (urdos_object)i, &object) || object.size > sizeof(chunk) * 4u) {
            continue;
        }
        MIX(object.kind);
        MIX(object.owner);
        for (j = 0u; j < object.size; j += sizeof(chunk)) {
            uint8_t whole[URDOS_OBJECT_SIZE_MAX];
            uint32_t k;

            if (!urdos_fs_object_read(&ref_fs, (urdos_object)i, whole, object.size)) {
                return 0u;
            }
            for (k = 0u; k < object.size; k++) {
                MIX(whole[k]);
            }
            break;
        }
    }
#undef MIX
    return h;
}

/* One transaction: '6F20' of the USIM deleted, then a file that fits only once the region is compacted. */
static bool delete_and_compact(void)
{
    urdos_file_spec spec = spec_of(URDOS_FILE_EF_TRANSPARENT, 0x6FF0u, tree.usim);
    uint32_t end = ref_fs.storage->size - ref_fs.data_start - ref_fs.data_used;
    urdos_tx own;
    urdos_tx *tx;

    spec.size = end + 100u;
    spec.arr_fid = 0x6F06u;
    /* The transaction of whoever owns the storage: the file system's own on the store, the owner's on a slice of it. */
    memset(&own, 0, sizeof(own));
    tx = urdos_tx_of(&own, &ref_fs);
    return urdos_tx_begin(tx) && urdos_fs_delete(&ref_fs, tree.big) == URDOS_FS_OK &&
           urdos_fs_create(&ref_fs, &spec, NULL) == URDOS_FS_OK && urdos_tx_commit(tx);
}

/*
 * On the store, every flash operation of a deletion and a compaction refused in turn, on both geometries: after the
 * power is back the file system is the one before or the one after, every other file and object as it was.
 */
static void test_delete_and_power(void)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    unsigned b;

    for (b = 0u; b < TEST_BACKINGS_STORED_COUNT; b++) {
        test_backing backing = test_stored_backing(b);
        uint32_t before;
        uint32_t after;
        unsigned long k;
        unsigned olds = 0u;
        unsigned news = 0u;
        bool whole = false;

        fresh_on(backing, 0u);
        memcpy(image, card_flash.bytes, card_flash.api.size);
        before = fs_digest();
        if (!delete_and_compact()) {
            CHECK(false);
            return;
        }
        after = fs_digest();
        CHECK(before != after);
        CHECK(power_cycle() && fs_digest() == after);
        for (k = 1u; k < 4000u && !whole; k++) {
            uint32_t now;

            memcpy(card_flash.bytes, image, card_flash.api.size);
            if (!power_cycle()) {
                CHECK(false);
                return;
            }
            card_flash.refuse_from = card_flash.ops + k;
            whole = delete_and_compact();
            card_flash.refuse_from = 0u;
            if (!power_cycle()) {
                CHECK(false);
                return;
            }
            now = fs_digest();
            olds += (now == before) ? 1u : 0u;
            news += (now == after) ? 1u : 0u;
            if (now != before && now != after) {
                CHECK(false);
                printf("  %s: refused from operation %lu, the file system is neither the one before nor the one after\n",
                       test_backing_name(backing), k);
                return;
            }
            CHECK(!whole || now == after);
            CHECK(!card_flash.violation);
        }
        CHECK(whole && olds > 0u && news > 0u);
        printf("fs: a deletion and a compaction in one transaction on the %s store: refused at each of %lu flash operations, "
               "%u times the file system before, %u times the one after\n", test_stored_name(b), k - 1u, olds, news);
    }
}

/* ---- random creations, writes, deletions and resizes against a model kept in RAM (choices 228 to 231) ---- */

typedef struct {
    bool live;
    urdos_node node;
    urdos_node parent; /* URDOS_NODE_NONE: the MF */
    uint16_t fid;
    uint8_t kind;
    uint16_t record_length;
    uint32_t size;
    uint8_t content[96];
} model_file;

static uint32_t model_seed;

static uint32_t model_rng(void)
{
    model_seed = model_seed * 1103515245u + 12345u;
    return model_seed >> 8;
}

/* The bodies of the live nodes and objects: inside [0, data_used), none overlapping another; the rest of it wiped. */
/* The highest data_used a test has seen: what a compaction leaves between data_used and it is wiped. */
static uint32_t high_water;

static bool region_sound(void)
{
    static uint8_t used[2048];
    urdos_file_info info;
    uint32_t i;
    uint32_t j;

    if (fs.data_used > sizeof(used) || fs.data_used > fs.storage->size - fs.data_start) {
        return false;
    }
    memset(used, 0, fs.data_used);
    for (i = 0u; i < fs.node_count; i++) {
        if (!urdos_fs_info(&fs, (urdos_node)i, &info)) {
            if (!urdos_fs_slot_free(&fs, (urdos_node)i)) {
                return false;
            }
            continue;
        }
        if ((info.flags & URDOS_FILE_LINK) != 0u || info.size == 0u) {
            continue;
        }
        if (info.body > fs.data_used || info.size > fs.data_used - info.body) {
            return false;
        }
        for (j = info.body; j < info.body + info.size; j++) {
            if (used[j] != 0u) {
                return false;
            }
            used[j] = 1u;
        }
    }
    for (j = 0u; j < fs.data_used; j++) {
        if (used[j] == 0u && small.bytes[fs.data_start + j] != 0xFFu) {
            return false;
        }
    }
    high_water = (fs.data_used > high_water) ? fs.data_used : high_water;
    for (j = fs.data_used; j < high_water; j++) {
        if (small.bytes[fs.data_start + j] != 0xFFu) {
            return false;
        }
    }
    return true;
}

static void test_random_layout(void)
{
    static model_file files[24];
    urdos_node mf;
    urdos_file_spec spec;
    unsigned step;
    unsigned compacted = 0u;
    unsigned deleted = 0u;
    unsigned resized = 0u;
    unsigned created = 0u;
    unsigned refused = 0u;

    model_seed = 0x4E31u;
    high_water = 0u;
    /* 24 nodes, no PIN, no object, 600 octets of content: room runs out often. */
    test_storage_reset(&small, 32u + 24u * 32u + 600u);
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 24u, 0u, 0u), URDOS_FS_OK);
    spec = spec_of(URDOS_FILE_MF, 0u, URDOS_NODE_NONE);
    CHECK_EQ_U(create(&spec, &mf), URDOS_FS_OK);
    memset(files, 0, sizeof(files));
    for (step = 0u; step < 3000u; step++) {
        unsigned pick = model_rng() % 24u;
        unsigned op = model_rng() % 10u;
        model_file *f = &files[pick];
        uint32_t used_before = fs.data_used;
        unsigned i;

        if (!f->live && op < 6u) {
            /* Created: a transparent EF, a linear fixed EF or a DF, under the MF or under a live DF of the model. */
            unsigned under = model_rng() % 24u;
            unsigned kind = model_rng() % 3u;
            urdos_node parent = (files[under].live && files[under].kind == URDOS_FILE_DF) ? files[under].node : mf;
            urdos_fs_error error;

            spec = spec_of(kind == 2u ? URDOS_FILE_DF : (kind == 1u ? URDOS_FILE_EF_LINEAR_FIXED : URDOS_FILE_EF_TRANSPARENT),
                           (uint16_t)(0x6F00u + pick), parent);
            spec.size = model_rng() % 96u;
            spec.record_length = (uint16_t)(1u + model_rng() % 8u);
            spec.record_count = (uint8_t)(1u + model_rng() % (96u / spec.record_length));
            if (spec.kind == URDOS_FILE_EF_TRANSPARENT && spec.size == 0u) {
                spec.size = 1u;
            }
            error = create(&spec, &f->node);
            if (error == URDOS_FS_ERR_FULL) {
                refused++;
            } else {
                CHECK_EQ_U(error, URDOS_FS_OK);
                if (error != URDOS_FS_OK) {
                    return;
                }
                created++;
                f->live = true;
                f->parent = (parent == mf) ? URDOS_NODE_NONE : parent;
                f->fid = spec.fid;
                f->kind = spec.kind;
                f->record_length = spec.record_length;
                f->size = (spec.kind == URDOS_FILE_EF_LINEAR_FIXED) ? (uint32_t)spec.record_length * spec.record_count
                                                                    : (spec.kind == URDOS_FILE_DF ? 0u : spec.size);
                memset(f->content, 0xFF, sizeof(f->content));
            }
        } else if (f->live && f->kind != URDOS_FILE_DF && op < 5u) {
            /* Written: the whole content, new octets. */
            for (i = 0u; i < f->size; i++) {
                f->content[i] = (uint8_t)model_rng();
            }
            CHECK(urdos_fs_write(&fs, f->node, 0u, f->content, f->size));
        } else if (f->live && op < 8u && f->kind != URDOS_FILE_DF) {
            /* Resized, by whole records for a linear fixed EF. */
            uint32_t size = model_rng() % 96u;
            urdos_fs_error error;

            if (f->kind == URDOS_FILE_EF_LINEAR_FIXED) {
                size = f->record_length * (1u + size % (96u / f->record_length));
            }
            error = urdos_fs_resize(&fs, f->node, size);
            if (error == URDOS_FS_ERR_FULL) {
                refused++;
            } else {
                CHECK_EQ_U(error, URDOS_FS_OK);
                if (size > f->size) {
                    memset(&f->content[f->size], 0xFF, size - f->size);
                }
                f->size = size;
                resized++;
            }
        } else if (f->live) {
            /* Deleted, a DF with every file the model has under it, by the model's own parents. */
            CHECK_EQ_U(urdos_fs_delete(&fs, f->node), URDOS_FS_OK);
            for (i = 0u; i < 24u; i++) {
                urdos_node up = files[i].parent;
                unsigned depth;

                for (depth = 0u; files[i].live && i != pick && up != URDOS_NODE_NONE && depth < 24u; depth++) {
                    unsigned j;

                    if (up == f->node) {
                        files[i].live = false;
                        break;
                    }
                    for (j = 0u; j < 24u && !(files[j].live && files[j].node == up); j++) {
                    }
                    up = (j < 24u) ? files[j].parent : URDOS_NODE_NONE;
                }
            }
            f->live = false;
            deleted++;
        }
        compacted += (fs.data_used < used_before && used_before != 0u) ? 1u : 0u;
        /* Every file of the model reads as the model has it; the region is sound. */
        for (i = 0u; i < 24u; i++) {
            urdos_file_info info;

            if (!files[i].live) {
                continue;
            }
            if (!urdos_fs_info(&fs, files[i].node, &info) || info.fid != files[i].fid ||
                (files[i].kind != URDOS_FILE_DF && !content_is(files[i].node, files[i].content, files[i].size))) {
                CHECK(false);
                printf("  random layout: step %u, file %u is not what the model has (kind %u fid %04X size %u, op %u on %u; fs: %u %04X %u)\n",
                       step, i, files[i].kind, files[i].fid, (unsigned)files[i].size, op, pick,
                       (unsigned)urdos_fs_info(&fs, files[i].node, &info), info.fid, (unsigned)info.size);
                return;
            }
        }
        if (!region_sound()) {
            CHECK(false);
            printf("  random layout: step %u, the content region is not sound\n", step);
            return;
        }
        /* And the file system holds no file the model does not: as many live nodes, the MF aside. */
        {
            urdos_file_info info;
            unsigned in_fs = 0u;
            unsigned in_model = 0u;

            for (i = 1u; i < fs.node_count; i++) {
                in_fs += urdos_fs_info(&fs, (urdos_node)i, &info) ? 1u : 0u;
            }
            for (i = 0u; i < 24u; i++) {
                in_model += files[i].live ? 1u : 0u;
            }
            if (in_fs != in_model) {
                CHECK(false);
                printf("  random layout: step %u, %u files in the file system and %u in the model\n", step, in_fs, in_model);
                return;
            }
        }
    }
    CHECK(created > 100u && deleted > 50u && resized > 50u && compacted > 10u && refused > 0u);
    printf("fs: 3000 random steps against a model: %u creations, %u deletions, %u resizes, %u refused for room, %u that "
           "compacted the region\n", created, deleted, resized, refused, compacted);
}

/* The readers of the node table skip a freed slot: the BER-TLV check of an image with one deleted file holds. */
static void test_readers_skip_free_slots(void)
{
    fresh_with(TEST_IMAGE_BERTLV);
    CHECK_EQ_U(urdos_bertlv_files_check(&ref_fs), URDOS_BERTLV_OK);
    CHECK_EQ_U(urdos_fs_delete(&ref_fs, tree.big), URDOS_FS_OK);
    CHECK(urdos_fs_slot_free(&ref_fs, tree.big) && !urdos_fs_slot_free(&ref_fs, tree.imsi));
    CHECK_EQ_U(urdos_bertlv_files_check(&ref_fs), URDOS_BERTLV_OK);
}

/*
 * On the test image: a growth that moves what lies above it keeps every object (the AKA keys and SQN arrays among
 * them); deleting an ADF frees the objects it owns and clears it as the last application, and a freed object slot is
 * taken again (choices 228 and 230).
 */
static void test_objects_and_applications(void)
{
    static const uint8_t seven[7] = { 7, 7, 7, 7, 7, 7, 7 };
    urdos_object_info object;
    urdos_object own;
    urdos_file_info info;
    uint32_t objects_before = 0u;
    uint32_t i;

    fresh_with(0u);
    for (i = 0u; i < ref_fs.object_count; i++) {
        uint8_t whole[URDOS_OBJECT_SIZE_MAX];

        if (urdos_fs_object_info(&ref_fs, (urdos_object)i, &object) && urdos_fs_object_read(&ref_fs, (urdos_object)i, whole, object.size)) {
            objects_before = objects_before * 31u + whole[0] + whole[object.size - 1u] + object.size;
        }
    }
    /* EF PL grows by 200 octets where it is: everything above it moves up, objects too. */
    CHECK(urdos_fs_info(&ref_fs, tree.pl, &info) && info.size == 6u);
    CHECK_EQ_U(urdos_fs_resize(&ref_fs, tree.pl, 206u), URDOS_FS_OK);
    {
        uint32_t objects_after = 0u;

        for (i = 0u; i < ref_fs.object_count; i++) {
            uint8_t whole[URDOS_OBJECT_SIZE_MAX];

            if (urdos_fs_object_info(&ref_fs, (urdos_object)i, &object) && urdos_fs_object_read(&ref_fs, (urdos_object)i, whole, object.size)) {
                objects_after = objects_after * 31u + whole[0] + whole[object.size - 1u] + object.size;
            }
        }
        CHECK_EQ_U(objects_after, objects_before);
    }
    /* The ISIM, the last application, goes with its objects. */
    CHECK(urdos_fs_set_last_application(&ref_fs, tree.isim) && urdos_fs_last_application(&ref_fs) == tree.isim);
    own = urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.isim);
    CHECK(own != URDOS_OBJECT_NONE);
    {
        /*
         * The object is the application's key: its octets are in the storage before the deletion and gone from where
         * the object was afterwards. Not finding the object any more is not enough, the body has to be wiped. (A file of
         * the image holds the same test octets, so the copies are counted: one fewer.)
         */
        static uint8_t secret[URDOS_OBJECT_SIZE_MAX];
        urdos_object_info key;
        uint32_t at;
        unsigned before = 0u;
        unsigned after = 0u;

        CHECK(urdos_fs_object_info(&ref_fs, own, &key) && key.size >= 16u && urdos_fs_object_read(&ref_fs, own, secret, key.size));
        for (at = 0u; at + key.size <= TEST_STORAGE_SIZE; at++) {
            before += (memcmp(&test_store.bytes[at], secret, key.size) == 0) ? 1u : 0u;
        }
        CHECK(before >= 1u);
        CHECK_EQ_U(urdos_fs_delete(&ref_fs, tree.isim), URDOS_FS_OK);
        for (at = 0u; at + key.size <= TEST_STORAGE_SIZE; at++) {
            after += (memcmp(&test_store.bytes[at], secret, key.size) == 0) ? 1u : 0u;
        }
        CHECK_EQ_U(after, before - 1u);
    }
    CHECK_EQ_U(urdos_fs_last_application(&ref_fs), URDOS_NODE_NONE);
    CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.isim) == URDOS_OBJECT_NONE && !urdos_fs_object_info(&ref_fs, own, &object));
    CHECK(urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, tree.usim) != URDOS_OBJECT_NONE);
    /* A new application takes the freed node, and its object a freed object slot: the counts do not grow. */
    {
        static const uint8_t name[] = { 0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x04, 0xFF, 0x00, 0x00, 0x00, 0x01 };
        urdos_file_spec spec;
        urdos_node adf;
        uint16_t nodes = ref_fs.node_count;
        uint16_t objects = ref_fs.object_count;

        memset(&spec, 0, sizeof(spec));
        spec.kind = URDOS_FILE_ADF;
        spec.parent = tree.mf;
        spec.lcs = URDOS_LCS_ACTIVATED;
        spec.arr_fid = 0x2F06u;
        spec.arr_record = 1u;
        spec.df_name = name;
        spec.df_name_len = sizeof(name);
        spec.link = URDOS_NODE_NONE;
        CHECK_EQ_U(urdos_fs_create(&ref_fs, &spec, &adf), URDOS_FS_OK);
        CHECK(adf < nodes && ref_fs.node_count == nodes && urdos_fs_slot_free(&ref_fs, adf) == false);
        memset(&object, 0, sizeof(object));
        object.kind = URDOS_OBJECT_AKA;
        object.owner = adf;
        object.size = sizeof(seven);
        CHECK_EQ_U(urdos_fs_object_create(&ref_fs, &object, seven), URDOS_FS_OK);
        CHECK(ref_fs.object_count == objects && urdos_fs_object_find(&ref_fs, URDOS_OBJECT_AKA, adf) < objects);
        /* The deleted ISIM's place is the new application's: the last application did not stay on it. */
        CHECK(adf == tree.isim && urdos_fs_last_application(&ref_fs) == URDOS_NODE_NONE);
    }
}

void test_fs(void)
{
    test_format_and_mount();
    test_create_rules();
    test_links_and_content();
    test_full();
    test_directories_and_pins();
    test_access_rule_file();
    test_delete_and_resize();
    test_compact_asked();
    test_delete_and_power();
    test_random_layout();
    test_readers_skip_free_slots();
    test_objects_and_applications();
}
