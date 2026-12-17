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
 * UrdOS tests: BER-TLV structure EFs, RETRIEVE DATA and SET DATA. TS 102 221 v18.4 clauses
 * 8.2.2.4, 11.1.1.4 and 11.3; the procedures of TS 102 230-2 v17.5 clause 6.9.2 are in
 * tests/test_conf_bertlv.c.
 */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "urdos/bertlv.h"
#include "support.h"

#define USIM "A0000000871002FF49FF0589"
#define PIN1 "30303030FFFFFFFF"
#define PIN2 "39393939FFFFFFFF"
#define ADM1 "3535353535353535"

/* ---- clause 11.3.0: the tags and lengths of the data objects ---- */

static const char *const TAKEN[] = {
    /* TS 102 230-2 v17.5 clause 6.9.2.3.5 step 4 */
    "80", "8F", "9E", "9F1F", "9F8100", "9F4F", "9FC340", "9F7F", "9FFF7F", "A0", "AF", "BE", "BF1F", "BF4F", "BF7F", "BF8100", "BFC340", "BFFF7F",
};
static const char *const REFUSED[] = {
    /* step 11 */
    "01", "40", "C0", "9F00", "9F8000", "9F01", "9F1E", "9F818000", "BF00", "BF8000", "BF01", "BF1E", "BF818000",
};

static void test_tags(void)
{
    uint8_t octets[4];
    uint8_t put[3];
    uint32_t tag;
    unsigned b;
    unsigned second;
    unsigned third;
    size_t i;

    /* Every first octet alone: a tag of one octet is the context-specific class without '1F' in b5 to b1. */
    for (b = 0u; b < 256u; b++) {
        bool one = (b & 0xC0u) == 0x80u && (b & 0x1Fu) != 0x1Fu;

        octets[0] = (uint8_t)b;
        tag = 0xFFFFFFFFu;
        CHECK_EQ_U(urdos_bertlv_tag_parse(octets, 1u, &tag), one ? 1u : 0u);
        if (one) {
            CHECK_EQ_U(tag, b);
        }
    }
    /* '9F' and 'BF' with every second octet: two octets for 31 to 127, three when the second has b8. */
    for (b = 0x9Fu; b <= 0xBFu; b += 0x20u) {
        for (second = 0u; second < 256u; second++) {
            octets[0] = (uint8_t)b;
            octets[1] = (uint8_t)second;
            CHECK_EQ_U(urdos_bertlv_tag_parse(octets, 2u, &tag), (second >= 0x1Fu && second < 0x80u) ? 2u : 0u);
            for (third = 0u; third < 256u; third += 0x3Fu) {
                bool three = second >= 0x81u && third < 0x80u;

                octets[2] = (uint8_t)third;
                CHECK_EQ_U(urdos_bertlv_tag_parse(octets, 3u, &tag), (second >= 0x1Fu && second < 0x80u) ? 2u : (three ? 3u : 0u));
                if (three) {
                    CHECK_EQ_U(tag, (b << 16) | (second << 8) | third);
                }
            }
        }
    }
    for (i = 0; i < sizeof(TAKEN) / sizeof(TAKEN[0]); i++) {
        size_t n = hex_bytes(TAKEN[i], octets, sizeof(octets));

        CHECK_EQ_U(urdos_bertlv_tag_parse(octets, n, &tag), n);
        CHECK_EQ_U(urdos_bertlv_tag_octets(tag), n);
        CHECK_EQ_U(urdos_bertlv_tag_put(tag, put), n);
        CHECK(memcmp(put, octets, n) == 0);
    }
    for (i = 0; i < sizeof(REFUSED) / sizeof(REFUSED[0]); i++) {
        size_t n = hex_bytes(REFUSED[i], octets, sizeof(octets));

        /* Refused as a whole: a four-octet tag is no tag, even though three of its octets would parse. */
        CHECK(urdos_bertlv_tag_parse(octets, n, &tag) != n);
    }
    /* Short of octets: '9F' alone, '9F 81' without its last. */
    CHECK_EQ_U(urdos_bertlv_tag_parse((const uint8_t[]){ 0x9F }, 1u, &tag), 0u);
    CHECK_EQ_U(urdos_bertlv_tag_parse((const uint8_t[]){ 0x9F, 0x81 }, 2u, &tag), 0u);
    CHECK_EQ_U(urdos_bertlv_tag_parse(octets, 0u, &tag), 0u);
}

static void test_lengths(void)
{
    static const struct {
        const char *octets;
        size_t taken; /* 0: refused */
        uint32_t value;
    } cases[] = {
        { "00", 1u, 0u },         { "7F", 1u, 0x7Fu },          { "80", 0u, 0u },               { "8100", 0u, 0u },
        { "817F", 0u, 0u },       { "8180", 2u, 0x80u },        { "81FF", 2u, 0xFFu },          { "8200FF", 0u, 0u },
        { "820100", 3u, 0x100u }, { "82FFFF", 3u, 0xFFFFu },    { "8300FFFF", 0u, 0u },         { "83010000", 4u, 0x10000u },
        { "83FFFFFF", 4u, 0xFFFFFFu }, { "8401000000", 0u, 0u }, { "81", 0u, 0u },              { "8201", 0u, 0u },
        { "830100", 0u, 0u },     { "FF", 0u, 0u },
    };
    static const uint32_t edges[] = { 0u, 1u, 0x7Fu, 0x80u, 0xFFu, 0x100u, 0xFFFFu, 0x10000u, 0xFFFFFFu };
    uint8_t octets[8];
    uint32_t value;
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t n = hex_bytes(cases[i].octets, octets, sizeof(octets));

        value = 0xFFFFFFFFu;
        CHECK_EQ_U(urdos_bertlv_length_parse(octets, n, &value), cases[i].taken);
        if (cases[i].taken != 0u) {
            CHECK_EQ_U(value, cases[i].value);
        }
    }
    for (i = 0; i < sizeof(edges) / sizeof(edges[0]); i++) {
        size_t n = urdos_bertlv_length_put(edges[i], octets);

        CHECK_EQ_U(n, urdos_bertlv_length_octets(edges[i]));
        CHECK_EQ_U(urdos_bertlv_length_parse(octets, n, &value), n);
        CHECK_EQ_U(value, edges[i]);
    }
    CHECK_EQ_U(urdos_bertlv_length_parse(octets, 0u, &value), 0u);
}

/* ---- the file system: a fourth kind of EF and its sizes ---- */

static test_storage small;
static urdos_fs fs;
static urdos_node mf;

static urdos_file_spec ber_spec(uint16_t fid, uint32_t reserved, uint32_t maximum)
{
    urdos_file_spec spec;

    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_EF_BER_TLV;
    spec.fid = fid;
    spec.parent = mf;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.arr_fid = 0x2F06u;
    spec.arr_record = 1u;
    spec.size = reserved;
    spec.max_size = maximum;
    spec.sfi_mode = URDOS_SFI_NONE;
    spec.link = URDOS_NODE_NONE;
    return spec;
}

static void small_fs(void)
{
    urdos_file_spec spec;

    test_storage_reset(&small, 8192u);
    CHECK_EQ_U(urdos_fs_format(&fs, &small.api, 16u, 0u, 0u), URDOS_FS_OK);
    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_MF;
    spec.fid = URDOS_FID_MF;
    spec.parent = URDOS_NODE_NONE;
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.link = URDOS_NODE_NONE;
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, &mf), URDOS_FS_OK);
}

static void test_ber_files(void)
{
    urdos_file_spec spec;
    urdos_file_info info;
    urdos_node node;
    urdos_node link;
    uint8_t body[64];
    size_t i;

    small_fs();
    /* TS 102 222 v17.1 clause 6.3: the reserved size is the body when there is no maximum. */
    spec = ber_spec(0x6F01u, 1024u, 0u);
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, &node), URDOS_FS_OK);
    CHECK(urdos_fs_info(&fs, node, &info));
    CHECK(info.kind == URDOS_FILE_EF_BER_TLV && info.size == 1024u && info.reserved == 1024u && info.max_size == 0u);
    CHECK(info.record_length == 0u && info.record_count == 0u && info.first_record == 0u);
    CHECK(urdos_fs_is_ef(info.kind) && !urdos_fs_is_directory(info.kind));
    /* A new body has no object: 'FF' from its start. */
    CHECK(urdos_fs_read(&fs, node, 1024u - sizeof(body), body, sizeof(body)));
    for (i = 0; i < sizeof(body); i++) {
        CHECK_EQ_U(body[i], 0xFF);
    }
    CHECK(!urdos_fs_read(&fs, node, 1024u, body, 1u));
    /* A maximum above the reservation is the body; one below it is a contradiction. */
    spec = ber_spec(0x6F02u, 100u, 200u);
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, &node), URDOS_FS_OK);
    CHECK(urdos_fs_info(&fs, node, &info));
    CHECK(info.size == 200u && info.reserved == 100u && info.max_size == 200u);
    spec = ber_spec(0x6F03u, 200u, 199u);
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec = ber_spec(0x6F03u, 200u, 200u);
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, &node), URDOS_FS_OK);
    CHECK(urdos_fs_info(&fs, node, &info));
    CHECK(info.size == 200u && info.reserved == 200u && info.max_size == 200u);
    /* Nothing reserved and no maximum: a file that holds nothing. */
    spec = ber_spec(0x6F04u, 0u, 0u);
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, &node), URDOS_FS_OK);
    CHECK(urdos_fs_info(&fs, node, &info));
    CHECK(info.size == 0u && info.reserved == 0u && info.max_size == 0u);
    /* Beyond what a length of four octets codes. */
    spec = ber_spec(0x6F05u, 0x1000000u, 0u);
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, NULL), URDOS_FS_ERR_PARAMETER);
    spec = ber_spec(0x6F05u, 1u, 0x1000000u);
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, NULL), URDOS_FS_ERR_PARAMETER);
    /* A link shows the sizes of its target and the target holds the content. */
    spec = ber_spec(0x6F06u, 0u, 0u);
    spec.link = urdos_fs_child(&fs, mf, 0x6F02u);
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, &link), URDOS_FS_OK);
    CHECK(urdos_fs_info(&fs, link, &info));
    CHECK(info.kind == URDOS_FILE_EF_BER_TLV && info.size == 200u && info.reserved == 100u && info.max_size == 200u);
    CHECK_EQ_U(urdos_fs_content_owner(&fs, link), spec.link);
    CHECK_EQ_U(urdos_fs_content_owner(&fs, spec.link), spec.link);
    CHECK_EQ_U(urdos_fs_content_owner(&fs, (urdos_node)(fs.node_count + 1u)), URDOS_NODE_NONE);
    /* The other kinds have no such sizes. */
    CHECK(urdos_fs_info(&fs, mf, &info));
    CHECK(info.reserved == 0u && info.max_size == 0u);
}

/* ---- the body: objects, the entries of transfers, sweeping ---- */

static urdos_node body_file(uint32_t size)
{
    urdos_file_spec spec;
    urdos_node node;

    small_fs();
    spec = ber_spec(0x6F10u, size, 0u);
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, &node), URDOS_FS_OK);
    return node;
}

static void body_is(urdos_node ef, const char *hex)
{
    uint8_t want[256];
    uint8_t got[256];
    size_t n = hex_bytes(hex, want, sizeof(want));

    CHECK(urdos_fs_read(&fs, ef, 0u, got, n));
    if (memcmp(got, want, n) != 0) {
        CHECK(false);
        printf("  the body differs from %s\n", hex);
    }
}

static void test_body(void)
{
    urdos_node ef = body_file(64u);
    urdos_bertlv_entry e;
    uint8_t list[16];
    size_t got;
    size_t total;
    uint32_t used;
    uint32_t end;

    /* Empty. */
    CHECK_EQ_U(urdos_bertlv_usage(&fs, ef, 0u, &used, &end), URDOS_BERTLV_OK);
    CHECK(used == 0u && end == 0u);
    CHECK_EQ_U(urdos_bertlv_find(&fs, ef, 0x81u, &e), URDOS_BERTLV_NONE);
    /* A whole object at once is visible; a part waits as its channel's entry, its first octet the channel. */
    CHECK_EQ_U(urdos_bertlv_append(&fs, ef, 0u, 0x81u, 2u, (const uint8_t[]){ 0x01, 0x02 }, 2u), URDOS_BERTLV_OK);
    CHECK_EQ_U(urdos_bertlv_append(&fs, ef, 3u, 0x9F1Fu, 3u, (const uint8_t[]){ 0xAA }, 1u), URDOS_BERTLV_OK);
    CHECK_EQ_U(urdos_bertlv_append(&fs, ef, 4u, 0x84u, 1u, NULL, 0u), URDOS_BERTLV_OK);
    /* The value octets not yet written are what the body held, 'FF' in a new one. */
    body_is(ef, "81020102 231F03AAFFFF 0401FF FF");
    CHECK_EQ_U(urdos_bertlv_find(&fs, ef, 0x81u, &e), URDOS_BERTLV_OK);
    CHECK(e.at == 0u && e.head == 2u && e.value == 2u && e.owner == URDOS_BERTLV_VISIBLE);
    /* Nobody reads a pending entry by its tag; its channel finds it. */
    CHECK_EQ_U(urdos_bertlv_find(&fs, ef, 0x9F1Fu, &e), URDOS_BERTLV_NONE);
    CHECK_EQ_U(urdos_bertlv_find_pending(&fs, ef, 3u, &e), URDOS_BERTLV_OK);
    CHECK(e.at == 4u && e.head == 3u && e.value == 3u && e.owner == 3u && e.tag == 0u);
    CHECK_EQ_U(urdos_bertlv_find_pending(&fs, ef, 5u, &e), URDOS_BERTLV_NONE);
    CHECK_EQ_U(urdos_bertlv_find_pending(&fs, ef, URDOS_CHANNELS_MAX, &e), URDOS_BERTLV_NONE);
    /* What is used counts the entries of the channels still writing. */
    CHECK_EQ_U(urdos_bertlv_usage(&fs, ef, 0u, &used, &end), URDOS_BERTLV_OK);
    CHECK(used == 4u && end == 13u);
    CHECK_EQ_U(urdos_bertlv_usage(&fs, ef, 1u << 3, &used, &end), URDOS_BERTLV_OK);
    CHECK_EQ_U(used, 10u);
    CHECK_EQ_U(urdos_bertlv_usage(&fs, ef, (1u << 3) | (1u << 4), &used, &end), URDOS_BERTLV_OK);
    CHECK_EQ_U(used, 13u);
    /* The tags of the objects alone, from any offset. */
    CHECK_EQ_U(urdos_bertlv_tags(&fs, ef, 0u, list, sizeof(list), &got, &total), URDOS_BERTLV_OK);
    CHECK(got == 1u && total == 1u && list[0] == 0x81u);
    /* The rest of channel 3's value, then its first octet: the object is there. */
    CHECK_EQ_U(urdos_bertlv_find_pending(&fs, ef, 3u, &e), URDOS_BERTLV_OK);
    CHECK_EQ_U(urdos_bertlv_write_value(&fs, ef, &e, 1u, (const uint8_t[]){ 0xBB, 0xCC }, 2u), URDOS_BERTLV_OK);
    CHECK_EQ_U(urdos_bertlv_write_value(&fs, ef, &e, 2u, (const uint8_t[]){ 0xBB, 0xCC }, 2u), URDOS_BERTLV_BROKEN);
    CHECK_EQ_U(urdos_bertlv_reveal(&fs, ef, &e, 0x81u), URDOS_BERTLV_BROKEN); /* not the tag it was made for */
    CHECK_EQ_U(urdos_bertlv_reveal(&fs, ef, &e, 0x9F1Fu), URDOS_BERTLV_OK);
    body_is(ef, "81020102 9F1F03AABBCC 0401 FF");
    CHECK_EQ_U(urdos_bertlv_tags(&fs, ef, 1u, list, sizeof(list), &got, &total), URDOS_BERTLV_OK);
    CHECK(got == 2u && total == 3u && list[0] == 0x9Fu && list[1] == 0x1Fu);
    CHECK_EQ_U(urdos_bertlv_find(&fs, ef, 0x9F1Fu, &e), URDOS_BERTLV_OK);
    CHECK_EQ_U(urdos_bertlv_read(&fs, ef, &e, 1u, list, 5u), URDOS_BERTLV_OK);
    CHECK(memcmp(list, (const uint8_t[]){ 0x1F, 0x03, 0xAA, 0xBB, 0xCC }, 5u) == 0);
    CHECK_EQ_U(urdos_bertlv_read(&fs, ef, &e, 1u, list, 6u), URDOS_BERTLV_BROKEN);
    /* A sweep keeps the channels still writing and takes out the rest, and the object it is told to. */
    CHECK_EQ_U(urdos_bertlv_sweep(&fs, ef, 1u << 4, 0x81u), URDOS_BERTLV_OK);
    body_is(ef, "9F1F03AABBCC 0401 FF");
    CHECK_EQ_U(urdos_bertlv_sweep(&fs, ef, 0u, 0u), URDOS_BERTLV_OK);
    body_is(ef, "9F1F03AABBCC FF");
    CHECK_EQ_U(urdos_bertlv_sweep(&fs, ef, 0u, 0x9F1Fu), URDOS_BERTLV_OK);
    body_is(ef, "FF");
    CHECK_EQ_U(urdos_bertlv_usage(&fs, ef, 0u, &used, &end), URDOS_BERTLV_OK);
    CHECK(used == 0u && end == 0u);
    /* The room: exactly full is full, no 'FF' after it; one octet more is not there. */
    CHECK_EQ_U(urdos_bertlv_append(&fs, ef, 0u, 0x81u, 62u, NULL, 0u), URDOS_BERTLV_OK);
    CHECK_EQ_U(urdos_bertlv_usage(&fs, ef, 1u, &used, &end), URDOS_BERTLV_OK);
    CHECK(used == 64u && end == 64u);
    CHECK_EQ_U(urdos_bertlv_append(&fs, ef, 1u, 0x82u, 0u, NULL, 0u), URDOS_BERTLV_FULL);
    CHECK_EQ_U(urdos_bertlv_sweep(&fs, ef, 0u, 0u), URDOS_BERTLV_OK);
    CHECK_EQ_U(urdos_bertlv_append(&fs, ef, 1u, 0x82u, 63u, NULL, 0u), URDOS_BERTLV_FULL);
    CHECK_EQ_U(urdos_bertlv_append(&fs, ef, URDOS_CHANNELS_MAX, 0x82u, 1u, NULL, 0u), URDOS_BERTLV_BROKEN);
    CHECK_EQ_U(urdos_bertlv_append(&fs, ef, 1u, 0x82u, 1u, (const uint8_t[]){ 1, 2 }, 2u), URDOS_BERTLV_BROKEN);
}

/* Bodies this module never writes are refused, not walked past their end. */
static void test_broken_bodies(void)
{
    /* Each the whole body: its end is where the octets end. */
    static const char *const bad[] = {
        "01",       /* no tag and no marker */
        "40",       /* a tag of another class */
        "C1",
        "9F",       /* the rest of the tag past the end of the body */
        "80",       /* a tag without a length */
        "8105",     /* a value past the end */
        "8180",     /* the indefinite form */
        "81810102", /* a length in a longer form than it needs */
        "1400",     /* the marker of a channel the card does not have */
        "3400",
        "0008",     /* an entry of channel 0 running past the end */
    };
    urdos_bertlv_entry e;
    uint32_t used;
    uint8_t octets[8];
    size_t i;

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        size_t n = hex_bytes(bad[i], octets, sizeof(octets));
        urdos_node ef = body_file((uint32_t)n);

        CHECK(urdos_fs_write(&fs, ef, 0u, octets, n));
        CHECK_EQ_U(urdos_bertlv_usage(&fs, ef, 0u, &used, NULL), URDOS_BERTLV_BROKEN);
        CHECK_EQ_U(urdos_bertlv_find(&fs, ef, 0x81u, &e), URDOS_BERTLV_BROKEN);
        CHECK_EQ_U(urdos_bertlv_body_check(&fs, ef), URDOS_BERTLV_BROKEN);
        CHECK_EQ_U(urdos_bertlv_sweep(&fs, ef, 0u, 0u), URDOS_BERTLV_BROKEN);
    }
    /* Not a BER-TLV EF at all. */
    CHECK_EQ_U(urdos_bertlv_usage(&fs, mf, 0u, &used, NULL), URDOS_BERTLV_BROKEN);
}

/* The one check both ways of installing put a profile's objects through (TCA v3.4.1, the File type). */
static void test_content_check(void)
{
    static const struct {
        const char *content;
        bool taken;
    } cases[] = {
        { "", true },
        { "8102 0102", true },
        { "8102 0102 8300", true },
        { "8102 0102 9F1F01AA BF8100 00", true },
        { "8102 0102 9F1F01AA BF8100 00 8200", true }, /* filling the body exactly: no 'FF' after */
        { "8102 0102 8102 0304", false },         /* "A tag can only appear once in an EF." */
        { "8102 0102 FF 8300", false },           /* octets after the end of the objects */
        { "8102 0102 FF FF FF 01", false },
        { "8102 0102 00", false },                /* the marker of a transfer */
        { "5C01 81", false },                     /* '5C' is no allocated tag */
        { "8181 0102", false },                   /* a length in a longer form than DER has */
    };
    uint8_t content[32];
    urdos_file_spec spec;
    urdos_node node;
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        urdos_node ef = body_file(14u);
        size_t n = hex_bytes(cases[i].content, content, sizeof(content));

        if (n != 0u) {
            CHECK(urdos_fs_write(&fs, ef, 0u, content, n));
        }
        CHECK_EQ_U(urdos_bertlv_body_check(&fs, ef), cases[i].taken ? URDOS_BERTLV_OK : URDOS_BERTLV_BROKEN);
        CHECK_EQ_U(urdos_bertlv_files_check(&fs), cases[i].taken ? URDOS_BERTLV_OK : URDOS_BERTLV_BROKEN);
    }
    /* Every BER-TLV EF is looked at; a link has no body of its own; the other files are no concern. */
    (void)body_file(8u);
    spec = ber_spec(0x6F11u, 8u, 0u);
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, &node), URDOS_FS_OK);
    spec = ber_spec(0x6F12u, 0u, 0u);
    spec.link = node;
    CHECK_EQ_U(urdos_fs_create(&fs, &spec, NULL), URDOS_FS_OK);
    CHECK_EQ_U(urdos_bertlv_files_check(&fs), URDOS_BERTLV_OK);
    CHECK(urdos_fs_write(&fs, node, 7u, (const uint8_t[]){ 0x00 }, 1u));
    CHECK_EQ_U(urdos_bertlv_files_check(&fs), URDOS_BERTLV_BROKEN);
}

/* ---- the commands, on the card ---- */

/*
 * The BER-TLV image on `backing`, the USIM selected, PIN 01 enabled (the image has it disabled,
 * which leaves its access conditions open) and verified, EF_BER-TLV_1 current.
 */
static void start(test_backing backing)
{
    fresh_on(backing, TEST_IMAGE_BERTLV);
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 28 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6FF1"), 0x9000);
}

/* A command of class '80' on a channel (Tables 10.3 and 10.4a), with data or with Le alone (data NULL). */
static unsigned on(uint8_t channel, uint8_t ins, uint8_t p2, const uint8_t *data, size_t len, uint8_t le)
{
    uint8_t apdu[URDOS_COMMAND_MAX];
    size_t n = 0u;

    apdu[n++] = (channel < 4u) ? (uint8_t)(0x80u | channel) : (uint8_t)(0xC0u | (channel - 4u));
    apdu[n++] = ins;
    apdu[n++] = 0x00u;
    apdu[n++] = p2;
    if (data != NULL) {
        apdu[n++] = (uint8_t)len;
        memcpy(&apdu[n], data, len);
        n += len;
    } else {
        apdu[n++] = le;
    }
    return run(apdu, n);
}

static unsigned get_response(uint8_t channel, uint8_t le)
{
    uint8_t apdu[5] = { (channel < 4u) ? channel : (uint8_t)(0x40u | (channel - 4u)), 0xC0, 0x00, 0x00, le };

    return run(apdu, sizeof(apdu));
}

/* What the buffers of the block helpers hold, and how many '62 F1' in a row the longest object of these tests gives (29). */
#define GOT_MAX 2048u
#define BLOCKS_MAX 64u
static unsigned blocks_in_a_row;

/*
 * RETRIEVE DATA, first block, and its part fetched whole with GET RESPONSE ('00' first, then the
 * length '6C xx' gives): the status the command had ('90 00' for '61 xx'), the part in got.
 */
static unsigned first_block(uint8_t channel, const uint8_t *tag, size_t tag_len, uint8_t *got, size_t *len)
{
    unsigned sw = on(channel, 0xCB, 0x80, tag, tag_len, 0u);
    unsigned fetched;

    *len = 0u;
    blocks_in_a_row = 0u;
    if (sw != 0x62F1u && (sw & 0xFF00u) != 0x6100u) {
        return sw;
    }
    fetched = get_response(channel, 0x00u);
    if ((fetched & 0xFF00u) == 0x6C00u) {
        fetched = get_response(channel, (uint8_t)(fetched & 0xFFu));
    }
    CHECK_EQ_U(fetched, 0x9000);
    if (fetched != 0x9000u || out_len < 2u || out_len - 2u > GOT_MAX) {
        return 0u;
    }
    *len = out_len - 2u;
    memcpy(got, out, *len);
    return ((sw & 0xFF00u) == 0x6100u) ? 0x9000u : sw;
}

/* Next block with Le, sent again with the length a '6C xx' gives. The status; the data appended to got at *len. */
static unsigned next_block(uint8_t channel, uint8_t le, uint8_t *got, size_t *len)
{
    unsigned sw = on(channel, 0xCB, 0x00, NULL, 0u, le);

    if ((sw & 0xFF00u) == 0x6C00u) {
        sw = on(channel, 0xCB, 0x00, NULL, 0u, (uint8_t)(sw & 0xFFu));
    }
    if (sw == 0x9000u || sw == 0x62F1u) {
        /* A card that keeps answering '62 F1', or more than the buffer holds, ends the transfer with a failure, not a loop. */
        blocks_in_a_row = (sw == 0x62F1u) ? blocks_in_a_row + 1u : 0u;
        if (out_len < 2u || *len + (out_len - 2u) > GOT_MAX || blocks_in_a_row > BLOCKS_MAX) {
            CHECK(false);
            return 0u;
        }
        memcpy(&got[*len], out, out_len - 2u);
        *len += out_len - 2u;
    }
    return sw;
}

/* The whole TLV of an object: first block, then next blocks of `le`. */
static unsigned retrieve(uint8_t channel, const char *tag_hex, uint8_t le, uint8_t *got, size_t *len)
{
    uint8_t tag[4];
    size_t tag_len = hex_bytes(tag_hex, tag, sizeof(tag));
    unsigned sw = first_block(channel, tag, tag_len, got, len);

    while (sw == 0x62F1u) {
        sw = next_block(channel, le, got, len);
    }
    return sw;
}

static unsigned set_hex(uint8_t channel, uint8_t p2, const char *hex)
{
    uint8_t data[URDOS_COMMAND_MAX];
    size_t n = hex_bytes(hex, data, sizeof(data));

    return on(channel, 0xDB, p2, data, n, 0u);
}

static bool object_is(uint8_t channel, const char *tag, const char *tlv)
{
    static uint8_t got[2048];
    uint8_t want[512];
    size_t len = 0u;
    size_t n = hex_bytes(tlv, want, sizeof(want));

    return retrieve(channel, tag, 0x00u, got, &len) == 0x9000u && len == n && memcmp(got, want, n) == 0;
}

/* 'A2 82 02 0E' and 526 octets in three blocks of TS 102 230-2 v17.5 clause 6.9.2.2.3: 01 to FB, 01 to FF, 01 to 14. */
static size_t block_of(unsigned which, uint8_t *data)
{
    size_t n = 0u;
    unsigned i;
    unsigned last = (which == 0u) ? 0xFBu : ((which == 1u) ? 0xFFu : 0x14u);

    for (i = 1u; i <= last; i++) {
        data[n++] = (uint8_t)i;
    }
    return n;
}

static void test_retrieve(void)
{
    static uint8_t got[2048];
    uint8_t initial[TEST_BERTLV_INITIAL];
    uint8_t octets[4];
    size_t len;
    size_t i;

    start(TEST_ON_BUFFER);
    test_bertlv_initial(initial);
    /* A short object at once: '61 xx' and its TLV. */
    CHECK_EQ_U(first_block(0u, (const uint8_t[]){ 0x81 }, 1u, got, &len), 0x9000);
    CHECK(len == 4u && memcmp(got, "\x81\x02\x01\x02", 4u) == 0);
    CHECK_EQ_U(on(0u, 0xCB, 0x00, NULL, 0u, 0x00u), 0x6A86); /* "fully retrieved" */
    /* A long one in blocks of 256, the last sent again with the length it has. */
    len = 0u;
    CHECK_EQ_U(retrieve(0u, "A2", 0x00u, got, &len), 0x9000);
    CHECK(len == 1444u && memcmp(got, &initial[4], 1444u) == 0);
    CHECK_EQ_U(on(0u, 0xCB, 0x00, NULL, 0u, 0x00u), 0x6A86);
    /* And in blocks of 50 (clause 6.9.2.1.3 step 25): every answer at most Le. */
    CHECK_EQ_U(first_block(0u, (const uint8_t[]){ 0xA2 }, 1u, got, &len), 0x62F1);
    while (len < 1444u) {
        size_t before = len;
        uint8_t le = (uint8_t)((1444u - len < 50u) ? 1444u - len : 50u);
        unsigned sw = next_block(0u, le, got, &len);

        CHECK(len - before == le);
        CHECK_EQ_U(sw, (len == 1444u) ? 0x9000u : 0x62F1u);
        if ((sw != 0x62F1u && sw != 0x9000u) || len == before) {
            break;
        }
    }
    CHECK(memcmp(got, &initial[4], 1444u) == 0);
    CHECK(object_is(0u, "83", "8300"));
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0x86 }, 1u, 0u), 0x6A88);
    /* The tag list: every object's tag. */
    CHECK(object_is(0u, "5C", "5C03 81A283"));
    /* Tags of the ranges are looked for; others are no tag (clause 6.9.2.3.5). */
    for (i = 0; i < sizeof(TAKEN) / sizeof(TAKEN[0]); i++) {
        size_t n = hex_bytes(TAKEN[i], octets, sizeof(octets));

        CHECK_EQ_U(on(0u, 0xCB, 0x80, octets, n, 0u), 0x6A88);
    }
    for (i = 0; i < sizeof(REFUSED) / sizeof(REFUSED[0]); i++) {
        size_t n = hex_bytes(REFUSED[i], octets, sizeof(octets));

        CHECK_EQ_U(on(0u, 0xCB, 0x80, octets, n, 0u), 0x6A80);
    }
    /* A tag and something after it is no tag. */
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0x81, 0x00 }, 2u, 0u), 0x6A80);
}

/* Over T = 0 the first block reaches the terminal by GET RESPONSE: what it fetches is what was sent. */
static void test_get_response_counts(void)
{
    static uint8_t got[2048];
    uint8_t initial[TEST_BERTLV_INITIAL];
    size_t len;

    start(TEST_ON_BUFFER);
    test_bertlv_initial(initial);
    /* 50 of the 256 octets waiting, then a next block: it goes on after those 50. */
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0xA2 }, 1u, 0u), 0x62F1);
    CHECK_EQ_U(get_response(0u, 50u), 0x61CE);
    memcpy(got, out, 50u);
    len = 50u;
    CHECK_EQ_U(next_block(0u, 50u, got, &len), 0x62F1);
    CHECK(len == 100u && memcmp(got, &initial[4], 100u) == 0);
    /* A part fetched in two: both count. */
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0xA2 }, 1u, 0u), 0x62F1);
    CHECK_EQ_U(get_response(0u, 6u), 0x61FA);
    CHECK_EQ_U(get_response(0u, 0xFAu), 0x9000);
    len = 0u;
    CHECK_EQ_U(next_block(0u, 4u, got, &len), 0x62F1);
    CHECK(len == 4u && memcmp(got, &initial[4u + 256u], 4u) == 0);
    /* Retransmit: the block before, as fetched. */
    CHECK_EQ_U(on(0u, 0xCB, 0x40, NULL, 0u, 4u), 0x62F1);
    CHECK(out_len == 6u && memcmp(out, &initial[4u + 256u], 4u) == 0);
    /* Nothing fetched: a next block starts at the beginning. */
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0xA2 }, 1u, 0u), 0x62F1);
    len = 0u;
    CHECK_EQ_U(next_block(0u, 8u, got, &len), 0x62F1);
    CHECK(len == 8u && memcmp(got, &initial[4], 8u) == 0);
    /* Le above what is left: '6C xx', and the pointer has not moved. */
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0x83 }, 1u, 0u), 0x6102);
    CHECK_EQ_U(get_response(0u, 1u), 0x6101);
    CHECK_EQ_U(on(0u, 0xCB, 0x00, NULL, 0u, 0x00u), 0x6C01);
    CHECK_EQ_U(on(0u, 0xCB, 0x00, NULL, 0u, 0x05u), 0x6C01);
    CHECK_EQ_U(on(0u, 0xCB, 0x00, NULL, 0u, 0x01u), 0x9000);
    CHECK(out_len == 3u && out[0] == 0x00u);
    CHECK_EQ_U(on(0u, 0xCB, 0x00, NULL, 0u, 0x01u), 0x6A86);
}

static void test_set(void)
{
    static uint8_t got[2048];
    uint8_t data[URDOS_COMMAND_MAX];
    uint8_t want[600];
    size_t n;
    size_t len;
    unsigned which;

    start(TEST_ON_BUFFER);
    /* A delete is a first block too (clause 11.3.0): the retrieval it comes between is over. */
    CHECK_EQ_U(first_block(0u, (const uint8_t[]){ 0xA2 }, 1u, got, &len), 0x62F1);
    CHECK_EQ_U(set_hex(0u, 0x80, "83"), 0x9000);
    CHECK_EQ_U(on(0u, 0xCB, 0x00, NULL, 0u, 0x00u), 0x6A86);
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0x83 }, 1u, 0u), 0x6A88);
    /* Replace, create, an object of no value, delete, delete of what is not there. */
    CHECK_EQ_U(set_hex(0u, 0x80, "81 02 0304"), 0x9000);
    CHECK(object_is(0u, "81", "8102 0304"));
    CHECK_EQ_U(set_hex(0u, 0x00, "81 02 0506"), 0x6A86); /* "Next block" after the whole object */
    CHECK_EQ_U(set_hex(0u, 0x80, "87 02 0506"), 0x9000);
    CHECK(object_is(0u, "87", "8702 0506"));
    CHECK_EQ_U(set_hex(0u, 0x80, "81 00"), 0x9000);
    CHECK(object_is(0u, "81", "8100"));
    CHECK_EQ_U(set_hex(0u, 0x80, "87"), 0x9000);
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0x87 }, 1u, 0u), 0x6A88);
    CHECK_EQ_U(set_hex(0u, 0x80, "87"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "9F1F"), 0x9000);
    /* 526 octets in three blocks over the 1444 of 'A2' (clause 6.9.2.2.3 steps 16 to 25). */
    n = 0u;
    data[n++] = 0xA2;
    data[n++] = 0x82;
    data[n++] = 0x02;
    data[n++] = 0x0E;
    n += block_of(0u, &data[n]);
    CHECK_EQ_U(on(0u, 0xDB, 0x80, data, n, 0u), 0x63F1);
    /* While it is written, nothing of 'A2' is there, not even for this channel. */
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0xA2 }, 1u, 0u), 0x6A88);
    memcpy(want, data, n);
    len = n;
    for (which = 1u; which <= 2u; which++) {
        size_t m = block_of(which, data);

        CHECK_EQ_U(on(0u, 0xDB, 0x00, data, m, 0u), (which == 2u) ? 0x9000u : 0x63F1u);
        memcpy(&want[len], data, m);
        len += m;
    }
    CHECK_EQ_U(len, 530u);
    CHECK_EQ_U(on(0u, 0xDB, 0x00, data, 1u, 0u), 0x6A86);
    len = 0u;
    CHECK_EQ_U(retrieve(0u, "A2", 0x00u, got, &len), 0x9000);
    CHECK(len == 530u && memcmp(got, want, 530u) == 0);
    /* Tag and length alone, then the value one octet at a time (clause 6.9.2.2.6). */
    CHECK_EQ_U(set_hex(0u, 0x80, "A2 02"), 0x63F1);
    CHECK_EQ_U(set_hex(0u, 0x00, "03"), 0x63F1);
    CHECK_EQ_U(set_hex(0u, 0x00, "04"), 0x9000);
    CHECK(object_is(0u, "A2", "A202 0304"));
    /* More than the length: '67 00', and nothing changed. */
    CHECK_EQ_U(set_hex(0u, 0x80, "A2 02 0506 01020304"), 0x6700);
    CHECK(object_is(0u, "A2", "A202 0304"));
    CHECK_EQ_U(set_hex(0u, 0x80, "A2 02"), 0x63F1);
    CHECK_EQ_U(set_hex(0u, 0x00, "05060708"), 0x6700);
    /* The replace began, so the old object is gone, and the transfer still waits for its two octets. */
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0xA2 }, 1u, 0u), 0x6A88);
    CHECK_EQ_U(set_hex(0u, 0x80, "A2 02"), 0x63F1);
    CHECK_EQ_U(set_hex(0u, 0x00, "0506"), 0x9000);
    CHECK(object_is(0u, "A2", "A202 0506"));
    /* Data no SET DATA has: no tag of the ranges, '5C', a length not in DER, no length at all with data. */
    CHECK_EQ_U(set_hex(0u, 0x80, "5C 02 0102"), 0x6A80);
    CHECK_EQ_U(set_hex(0u, 0x80, "01 01 00"), 0x6A80);
    CHECK_EQ_U(set_hex(0u, 0x80, "88 8101 00"), 0x6A80);
    CHECK_EQ_U(set_hex(0u, 0x80, "88 80"), 0x6A80);
    CHECK_EQ_U(set_hex(0u, 0x80, "9F"), 0x6A80);
}

/* The free memory of the FCP ('A5' '83'), and the largest object it promises (clause 6.9.2.3.6). */
static uint32_t free_memory(void)
{
    size_t i;

    CHECK_EQ_U(run_hex("00 A4 00 04 02 6FF1") & 0xFF00u, 0x6100u);
    CHECK_EQ_U(get_response(0u, out[1]), 0x9000);
    for (i = 2u; i + 1u < out_len; i++) {
        if (out[i] == 0xA5u) {
            CHECK(out[i + 2u] == 0x83u && out[i + 3u] == 2u);
            return ((uint32_t)out[i + 4u] << 8) | out[i + 5u];
        }
    }
    CHECK(false);
    return 0u;
}

static void test_room(void)
{
    uint8_t data[URDOS_COMMAND_MAX];
    uint32_t room;
    uint32_t value;
    uint32_t sent;

    start(TEST_ON_BUFFER);
    room = free_memory();
    CHECK_EQ_U(room, TEST_BERTLV_RESERVED - TEST_BERTLV_INITIAL);
    if (room != TEST_BERTLV_RESERVED - TEST_BERTLV_INITIAL) {
        return; /* the lengths below are computed from it, and another value would send blocks without end */
    }
    /* The object of exactly that many octets: tag '91' and a length of three octets. */
    value = room - 4u;
    data[0] = 0x91;
    data[1] = 0x82;
    data[2] = (uint8_t)(value >> 8);
    data[3] = (uint8_t)(value & 0xFFu);
    CHECK_EQ_U(on(0u, 0xDB, 0x80, data, 4u, 0u), 0x63F1);
    memset(data, 0x5A, sizeof(data));
    for (sent = 0u; sent < value;) {
        uint32_t n = (value - sent < 200u) ? value - sent : 200u;

        CHECK_EQ_U(on(0u, 0xDB, 0x00, data, n, 0u), (sent + n == value) ? 0x9000u : 0x63F1u);
        sent += n;
    }
    CHECK_EQ_U(free_memory(), 0u);
    /* Deleted, the room is back; one octet more than it is not there, and nothing was taken. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "91"), 0x9000);
    CHECK_EQ_U(free_memory(), room);
    value = room - 3u;
    data[0] = 0x91;
    data[1] = 0x82;
    data[2] = (uint8_t)(value >> 8);
    data[3] = (uint8_t)(value & 0xFFu);
    CHECK_EQ_U(on(0u, 0xDB, 0x80, data, 4u, 0u), 0x6A84);
    CHECK_EQ_U(free_memory(), room);
    /* A replace counts the room its object frees. */
    value = room + 1444u - 4u;
    data[0] = 0xA2;
    data[1] = 0x82;
    data[2] = (uint8_t)(value >> 8);
    data[3] = (uint8_t)(value & 0xFFu);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(on(0u, 0xDB, 0x80, data, 4u, 0u), 0x63F1);
}

static void test_retransmit(void)
{
    static uint8_t got[2048];
    uint8_t data[URDOS_COMMAND_MAX];
    size_t n;
    size_t len;

    start(TEST_ON_BUFFER);
    /* SET DATA (clause 6.9.2.2.5): the same block again; after the last block too. */
    n = 0u;
    data[n++] = 0xA2;
    data[n++] = 0x82;
    data[n++] = 0x02;
    data[n++] = 0x0E;
    n += block_of(0u, &data[n]);
    CHECK_EQ_U(on(0u, 0xDB, 0x80, data, n, 0u), 0x63F1);
    /* The first block again, its first octet of value another: taken. */
    data[4] = 0xEE;
    CHECK_EQ_U(on(0u, 0xDB, 0x40, data, n, 0u), 0x63F1);
    /* The next block, and that one again in another size: refused, and the error ends the right to send it again. */
    n = block_of(1u, data);
    CHECK_EQ_U(on(0u, 0xDB, 0x00, data, n, 0u), 0x63F1);
    CHECK_EQ_U(on(0u, 0xDB, 0x40, data, n - 1u, 0u), 0x6985);
    CHECK_EQ_U(on(0u, 0xDB, 0x40, data, n, 0u), 0x6985);
    /* The transfer goes on, and its last block may be sent again. */
    n = block_of(2u, data);
    CHECK_EQ_U(on(0u, 0xDB, 0x00, data, n, 0u), 0x9000);
    data[19] = 0x99;
    CHECK_EQ_U(on(0u, 0xDB, 0x40, data, n, 0u), 0x9000);
    len = 0u;
    CHECK_EQ_U(retrieve(0u, "A2", 0x00u, got, &len), 0x9000);
    CHECK(len == 530u && got[4] == 0xEEu && got[254] == 0xFBu && got[255] == 0x01u && got[529] == 0x99u);
    /* A first block again needs its tag and length as they were. */
    CHECK_EQ_U(set_hex(0u, 0x80, "A3 05 0102"), 0x63F1);
    CHECK_EQ_U(set_hex(0u, 0x40, "A3 06 0102"), 0x6985);
    CHECK_EQ_U(set_hex(0u, 0x80, "A3 05 0102"), 0x63F1);
    CHECK_EQ_U(set_hex(0u, 0x40, "A4 05 0102"), 0x6985);
    /* RETRIEVE DATA (clause 6.9.2.1.5): the previous block, with the status it had. */
    CHECK_EQ_U(first_block(0u, (const uint8_t[]){ 0xA2 }, 1u, got, &len), 0x62F1);
    len = 0u;
    CHECK_EQ_U(next_block(0u, 0x00u, got, &len), 0x62F1);
    CHECK_EQ_U(on(0u, 0xCB, 0x40, NULL, 0u, 0x00u), 0x62F1);
    CHECK(out_len == 258u && memcmp(out, got, 256u) == 0);
    len = 0u;
    CHECK_EQ_U(next_block(0u, 0x00u, got, &len), 0x9000);
    CHECK_EQ_U(len, 18u);
    CHECK_EQ_U(on(0u, 0xCB, 0x40, NULL, 0u, 18u), 0x9000);
    CHECK(out_len == 20u && memcmp(out, got, 18u) == 0);
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0x86 }, 1u, 0u), 0x6A88);
    CHECK_EQ_U(on(0u, 0xCB, 0x40, NULL, 0u, 18u), 0x6985);
    /* Retransmit with no transfer at all. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(on(0u, 0xCB, 0x40, NULL, 0u, 1u), 0x6985);
    CHECK_EQ_U(set_hex(0u, 0x40, "01"), 0x6985);
}

static void test_fcp(void)
{
    static const uint8_t want[] = {
        0x82, 0x02, 0x79, 0x21, 0x83, 0x02, 0x6F, 0xF1,
        0xA5, 0x0B, 0x83, 0x02, 0x02, 0x56, 0x84, 0x01, 0x01, 0x85, 0x02, 0x08, 0x00,
        0x8A, 0x01, 0x05, 0x8B, 0x03, 0x6F, 0x06, 0x02,
        0x80, 0x02, 0x05, 0xAA, 0x81, 0x02, 0x08, 0x20, 0x88, 0x01, 0xE0, /* '81': the body and the node of 32 */
    };

    start(TEST_ON_BUFFER);
    CHECK_EQ_U(run_hex("00 A4 00 04 02 6FF1"), 0x612A);
    CHECK_EQ_U(get_response(0u, 0x2A), 0x9000);
    CHECK(out_len == 2u + 2u + sizeof(want) && out[0] == 0x62u && out[1] == sizeof(want) && memcmp(&out[2], want, sizeof(want)) == 0);
    /* After the updates of clause 6.9.2.3.6 step 5: 12 octets. */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "81 04 03040506"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "A2"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "85 02 0102"), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 04 02 6FF1"), 0x612A);
    CHECK_EQ_U(get_response(0u, 0x2A), 0x9000);
    CHECK(out[2u + 29u] == 0x80u && out[2u + 31u] == 0x00u && out[2u + 32u] == 12u);
}

static void test_parameters(void)
{
    start(TEST_ON_BUFFER);
    /* P1 is '00'; b8 b7 '11' is RFU; a next or repeated block names no SFI; SFI 31 is none. */
    CHECK_EQ_U(run_hex("80 CB 01 80 01 81"), 0x6A86);
    CHECK_EQ_U(run_hex("80 CB 00 C0 01 81"), 0x6A86);
    CHECK_EQ_U(run_hex("80 CB 00 01 00"), 0x6A86);
    CHECK_EQ_U(run_hex("80 CB 00 9F 01 81"), 0x6A86);
    CHECK_EQ_U(run_hex("80 DB 01 80 02 8100"), 0x6A86);
    CHECK_EQ_U(run_hex("80 DB 00 41 01 00"), 0x6A86);
    /* b6 is not coded. */
    CHECK_EQ_U(run_hex("80 CB 00 A0 01 81"), 0x6104);
    /* The SFI of the first block names the EF, which becomes the current one. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(run_hex("80 CB 00 81 01 81"), 0x6981); /* SFI 1 of the USIM: no BER-TLV EF */
    CHECK_EQ_U(run_hex("80 CB 00 9C 01 81"), 0x6104);
    CHECK_EQ_U(run_hex("80 CB 00 9D 01 81"), 0x6A82);
    /* A transparent EF current: not this structure. */
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6F07"), 0x9000);
    CHECK_EQ_U(run_hex("80 CB 00 80 01 81"), 0x6981);
    CHECK_EQ_U(run_hex("80 DB 00 80 02 8100"), 0x6981);
    CHECK_EQ_U(run_hex("80 CB 00 00 00"), 0x6981);
    /* PIN 01 enabled and not verified in this card session: READ and UPDATE are refused (EF.ARR record 2). */
    CHECK(power_cycle());
    CHECK_EQ_U(run_hex("00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(run_hex("80 CB 00 80 01 81"), 0x6982);
    CHECK_EQ_U(run_hex("80 DB 00 80 02 8100"), 0x6982);
    /* Deactivated: neither reads nor writes, as for the other EFs (Table 11.7b). */
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK(urdos_fs_set_lcs(&ref_fs, tree.ber_tlv, URDOS_LCS_DEACTIVATED));
    CHECK_EQ_U(run_hex("80 CB 00 80 01 81"), 0x6984);
    CHECK_EQ_U(run_hex("80 DB 00 80 02 8100"), 0x6984);
    CHECK(urdos_fs_set_lcs(&ref_fs, tree.ber_tlv, URDOS_LCS_ACTIVATED));
    /* SET DATA without data; READ BINARY and UPDATE BINARY on the EF. */
    CHECK_EQ_U(run_hex("80 DB 00 80"), 0x6700);
    CHECK_EQ_U(run_hex("00 B0 00 00 01"), 0x6981);
    CHECK_EQ_U(run_hex("00 D6 00 00 01 00"), 0x6981);
}

static void test_ber_channels(void)
{
    start(TEST_ON_BUFFER);
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x9000);
    CHECK_EQ_U(out[0], 1u);
    /* A channel opened from the basic channel starts in the MF (Table 8.3). */
    CHECK_EQ_U(run_on(1u, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(1u, "00 A4 00 0C 02 6FF1"), 0x9000);
    /* Two transfers in one file at once, and the tag list of each channel names the other's. */
    CHECK_EQ_U(set_hex(0u, 0x80, "84 04 0102"), 0x63F1);
    CHECK_EQ_U(set_hex(1u, 0x80, "85 04 0A0B"), 0x63F1);
    CHECK(object_is(0u, "5C", "5C04 81A28385"));
    /* That RETRIEVE DATA was a first block on channel 0: its transfer of '84' is over. */
    CHECK_EQ_U(set_hex(0u, 0x00, "0304"), 0x6A86);
    CHECK(object_is(1u, "5C", "5C03 81A283"));
    /* And channel 1's RETRIEVE DATA ended its own transfer: it starts again and ends it. */
    CHECK_EQ_U(run_on(1u, "00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(set_hex(1u, 0x80, "85 04 0A0B"), 0x63F1);
    CHECK_EQ_U(set_hex(1u, 0x00, "0C0D"), 0x9000);
    /* Its pointer is still on '85': nobody else reads, replaces or deletes it. */
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0x85 }, 1u, 0u), 0x6985);
    CHECK_EQ_U(set_hex(0u, 0x80, "85"), 0x6985);
    CHECK_EQ_U(set_hex(0u, 0x80, "85 01 00"), 0x6985);
    /* A retrieval's pointer keeps others from writing it, not from reading it. */
    CHECK_EQ_U(run_on(1u, "00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK(object_is(0u, "85", "8504 0A0B0C0D"));
    CHECK(object_is(1u, "85", "8504 0A0B0C0D"));
    CHECK_EQ_U(set_hex(0u, 0x80, "85"), 0x6985);
    CHECK_EQ_U(run_on(1u, "00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "85"), 0x9000);
    /* A channel closed in the middle of a transfer: its entry is free space for the next write. */
    CHECK_EQ_U(set_hex(1u, 0x80, "86 82 0100 00"), 0x63F1);
    CHECK_EQ_U(run_hex("00 70 80 01"), 0x9000);
    CHECK_EQ_U(free_memory(), TEST_BERTLV_RESERVED - TEST_BERTLV_INITIAL);
    CHECK_EQ_U(run_hex("00 20 00 01 08 " PIN1), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "87 01 07"), 0x9000);
    CHECK_EQ_U(free_memory(), TEST_BERTLV_RESERVED - TEST_BERTLV_INITIAL - 3u);
    CHECK(object_is(0u, "5C", "5C04 81A28387"));
    /* Nor does the closed channel's pointer hold '86': the basic channel writes it itself. */
    CHECK_EQ_U(set_hex(0u, 0x80, "86 01 06"), 0x9000);
    CHECK(object_is(0u, "86", "8601 06"));
}

/*
 * Where a transfer ends (clause 11.3.0): a command "that modifies the current EF" aborts it, and
 * one that leaves the current EF as it is does not, also when it fails. Each is seen from the
 * channel's own next block, after a way back to the file that is no selection.
 */
static void test_pointer_moves(void)
{
    static uint8_t got[2048];
    size_t len = 0u;

    start(TEST_ON_BUFFER);
    /* An SFI of another EF (READ BINARY of EF.IMSI by '07'), then back by the file's own SFI '1C', in a command its structure refuses. */
    CHECK_EQ_U(set_hex(0u, 0x80, "88 04 0102"), 0x63F1);
    CHECK_EQ_U(run_hex("00 B0 87 00 09"), 0x9000);
    CHECK_EQ_U(run_hex("00 B0 9C 00 01"), 0x6981);
    CHECK_EQ_U(set_hex(0u, 0x00, "0304"), 0x6A86);
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0x88 }, 1u, 0u), 0x6A88);
    /* An SFI of the current EF, in a command that fails: the retrieval goes on. */
    CHECK_EQ_U(first_block(0u, (const uint8_t[]){ 0xA2 }, 1u, got, &len), 0x62F1);
    CHECK_EQ_U(run_hex("00 B0 9C 00 01"), 0x6981);
    CHECK_EQ_U(next_block(0u, 0x00u, got, &len), 0x62F1);
    /* ACTIVATE FILE of another EF makes that the current EF; back on the file by ACTIVATE FILE of the file itself, nothing goes on. */
    CHECK_EQ_U(run_hex("00 20 00 81 08 " PIN2), 0x9000);
    CHECK_EQ_U(run_hex("00 20 00 0A 08 " ADM1), 0x9000);
    CHECK_EQ_U(run_hex("00 A4 00 0C 02 6FF3"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x80, "88 04 0102"), 0x63F1);
    CHECK_EQ_U(run_hex("00 44 00 00 02 6F39"), 0x9000);
    CHECK_EQ_U(run_hex("00 44 00 00 02 6FF3"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x00, "0304"), 0x6A86);
    CHECK_EQ_U(on(0u, 0xCB, 0x80, (const uint8_t[]){ 0x88 }, 1u, 0u), 0x6A88);
    /* ACTIVATE FILE of the current EF leaves it the current EF, and the transfer with it. */
    CHECK_EQ_U(set_hex(0u, 0x80, "89 02 01"), 0x63F1);
    CHECK_EQ_U(run_hex("00 44 00 00 02 6FF3"), 0x9000);
    CHECK_EQ_U(set_hex(0u, 0x00, "02"), 0x9000);
    CHECK(object_is(0u, "89", "8902 0102"));
}

/*
 * Clause 12.1.1.1: GET RESPONSE on another channel loses the response ('6F 00' on both), so the
 * part of a first block it would have fetched was never sent and the next block starts the TLV.
 */
static void test_response_elsewhere(void)
{
    static uint8_t got[2048];
    size_t len = 0u;

    start(TEST_ON_BUFFER);
    CHECK_EQ_U(run_hex("00 70 00 00 01"), 0x9000);
    CHECK_EQ_U(run_on(1u, "00 A4 04 0C 0C " USIM), 0x9000);
    CHECK_EQ_U(run_on(1u, "00 A4 00 0C 02 6FF1"), 0x9000);
    CHECK_EQ_U(on(1u, 0xCB, 0x80, (const uint8_t[]){ 0xA2 }, 1u, 0u), 0x62F1);
    CHECK_EQ_U(get_response(0u, 0x00u), 0x6F00);
    CHECK_EQ_U(get_response(1u, 0x00u), 0x6F00);
    CHECK_EQ_U(next_block(1u, 0x00u, got, &len), 0x62F1);
    CHECK(len == 256u && memcmp(got, "\xA2\x82\x05\xA0", 4u) == 0);
}

/* After a power cut: the card, the USIM, PIN 01 and EF_BER-TLV_1 again; false when it does not come back. */
static bool again(void)
{
    if (!power_cycle()) {
        return false;
    }
    return run_hex("00 A4 04 0C 0C " USIM) == 0x9000u && run_hex("00 20 00 01 08 " PIN1) == 0x9000u &&
           run_hex("00 A4 00 0C 02 6FF1") == 0x9000u;
}

/* 'A2' as it was, gone, or the new one of 256 octets; the other objects as they were; the room what they leave. */
static unsigned state_after(void)
{
    static uint8_t got[2048];
    uint8_t initial[TEST_BERTLV_INITIAL];
    size_t len = 0u;
    unsigned sw;
    unsigned seen;
    unsigned i;

    test_bertlv_initial(initial);
    if (!object_is(0u, "81", "8102 0102") || !object_is(0u, "83", "8300")) {
        return 99u;
    }
    sw = retrieve(0u, "A2", 0x00u, got, &len);
    if (sw == 0x6A88u) {
        seen = 1u;
    } else if (sw == 0x9000u && len == 1444u && memcmp(got, &initial[4], 1444u) == 0) {
        seen = 0u;
    } else if (sw == 0x9000u && len == 260u && memcmp(got, "\xA2\x82\x01\x00", 4u) == 0) {
        seen = 2u;
        for (i = 0u; i < 256u; i++) {
            if (got[4u + i] != (uint8_t)i) {
                seen = 99u;
            }
        }
    } else {
        return 99u;
    }
    {
        uint32_t used = 6u + ((seen == 0u) ? 1444u : (seen == 2u) ? 260u : 0u);

        if (free_memory() != TEST_BERTLV_RESERVED - used) {
            return 99u;
        }
    }
    return seen;
}

/*
 * A power cut during every flash operation of a segmented SET DATA, in each of the three ways
 * the flash model has: afterwards the file is as before the command or as after it, never with a
 * half object, and no transfer outlives the card session (clause 11.3.2.1: an aborted transfer
 * leaves no object with its tag). The next SET DATA takes the entry the cut left for free space.
 */
static void test_power_cut(test_backing backing)
{
    static uint8_t image[FLASH_MODEL_BYTES];
    uint8_t first[4u + 100u];
    uint8_t last[156];
    unsigned step;
    unsigned seen[3] = { 0u, 0u, 0u };
    unsigned i;

    first[0] = 0xA2;
    first[1] = 0x82;
    first[2] = 0x01;
    first[3] = 0x00;
    for (i = 0u; i < 100u; i++) {
        first[4u + i] = (uint8_t)i;
    }
    for (i = 0u; i < 156u; i++) {
        last[i] = (uint8_t)(100u + i);
    }
    for (step = 0u; step < 2u; step++) {
        unsigned long total;
        unsigned long cut;
        int style;

        start(backing);
        if (step == 1u) {
            CHECK_EQ_U(on(0u, 0xDB, 0x80, first, sizeof(first), 0u), 0x63F1);
        }
        memcpy(image, card_flash.bytes, card_flash.api.size);
        card_flash.ops = 0u;
        CHECK_EQ_U((step == 0u) ? on(0u, 0xDB, 0x80, first, sizeof(first), 0u) : on(0u, 0xDB, 0x00, last, sizeof(last), 0u),
                   (step == 0u) ? 0x63F1u : 0x9000u);
        total = card_flash.ops;
        CHECK(total >= 1u);
        /* What the card said it did is there after the power goes: the replace begun, or the new object whole. */
        if (!again()) {
            CHECK(false);
            return;
        }
        CHECK_EQ_U(state_after(), (step == 0u) ? 1u : 2u);
        for (cut = 1u; cut <= total; cut++) {
            for (style = CUT_NOTHING; style <= CUT_PART; style++) {
                unsigned after;

                /* The flash as it was before the command, in the transfer's own card session. */
                memcpy(card_flash.bytes, image, card_flash.api.size);
                if (!again()) {
                    CHECK(false);
                    return;
                }
                if (step == 1u && on(0u, 0xDB, 0x80, first, sizeof(first), 0u) != 0x63F1u) {
                    CHECK(false);
                    return;
                }
                card_flash.ops = 0u;
                card_flash.cut_at = cut;
                card_flash.style = (cut_style)style;
                card_flash.rng = (uint32_t)(cut * 7919u + (unsigned long)style) | 1u;
                (void)((step == 0u) ? on(0u, 0xDB, 0x80, first, sizeof(first), 0u) : on(0u, 0xDB, 0x00, last, sizeof(last), 0u));
                card_flash.cut_at = 0u;
                if (!again()) {
                    CHECK(false);
                    return;
                }
                after = state_after();
                /* The first block takes the old object away; only the last can bring the new one. */
                if (after > 2u || (step == 0u && after == 2u) || (step == 1u && after == 0u)) {
                    CHECK(false);
                    printf("  a cut at operation %lu of %lu (%d) left the file as no command does\n", cut, total, style);
                    return;
                }
                seen[after]++;
                /* The next write sweeps what the cut left. */
                CHECK_EQ_U(set_hex(0u, 0x80, "A3 01 00"), 0x9000);
                CHECK_EQ_U(free_memory(), TEST_BERTLV_RESERVED - 6u - ((after == 0u) ? 1444u : (after == 2u) ? 260u : 0u) - 3u);
            }
        }
    }
    /*
     * Both outcomes of a cut happened. A cut can keep the new object only where the flash
     * finished the commit and the card never heard of it, which one geometry rolls back: the
     * card had answered an error, so either is the command not having been done.
     */
    CHECK(seen[0] > 0u && seen[1] > 0u);
}

void test_bertlv(void)
{
    test_tags();
    test_lengths();
    test_ber_files();
    test_body();
    test_broken_bodies();
    test_content_check();
    test_retrieve();
    test_get_response_counts();
    test_set();
    test_room();
    test_retransmit();
    test_fcp();
    test_parameters();
    test_ber_channels();
    test_pointer_moves();
    test_response_elsewhere();
    test_power_cut(TEST_ON_STORE_PAGE);
    test_power_cut(TEST_ON_STORE_SECTOR);
    /* And on a slice of each store, the transaction its owner's. */
    test_power_cut(TEST_ON_SLICE_PAGE);
    test_power_cut(TEST_ON_SLICE_SECTOR);
}
