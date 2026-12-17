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
 * UrdOS: the file system of a profile on a storage. TS 102 221 v18.4 clause 8.
 *
 * Layout, all numbers big endian:
 *   header (32 bytes)   "URDOSFS", version, node capacity, node count, content bytes in use
 *   node table          one 32-byte node per file, in the order of creation; node 0 is the MF
 *   PIN table           one 16-byte entry per PIN or PUK
 *   content             EF bodies, and for a directory its DF name and key references
 *
 * A file deleted frees its node (kind URDOS_FILE_NONE), which the next creation takes again, the lowest index
 * first, and its body, wiped at once. Content is taken from the end of the region; when the end has no room
 * left the region is compacted: live bodies moved down in the order of their offsets, every offset rewritten,
 * the rest wiped (TS 102 222 v17.1 clauses 6.4 and 6.10). The transactions around every write are the store's.
 */
#include <string.h>

#include "urdos/fs.h"
#include "urdos/wipe.h"

#define HEADER_SIZE 32u
#define NODE_SIZE 32u
#define PIN_SIZE 16u
#define OBJECT_SIZE 16u
#define FORMAT_VERSION 2u
/*
 * What a wipe leaves: 'FF', the value of storage that was never written. On a slice of the store a stretch of 'FF'
 * that was never written takes no page, so wiping a body that was given room and not filled costs nothing
 * An earlier version's wipe wrote '00'.
 */
#define WIPED 0xFFu

static const uint8_t MAGIC[7] = { 'U', 'R', 'D', 'O', 'S', 'F', 'S' };

/* Offsets inside the header. */
#define H_VERSION 7u
#define H_NODE_CAPACITY 8u
#define H_NODE_COUNT 10u
#define H_DATA_USED 12u
#define H_PIN_CAPACITY 16u
#define H_PIN_COUNT 18u
#define H_OBJECT_CAPACITY 20u
#define H_OBJECT_COUNT 22u
/*
 * The applications that were active last, most recent first: URDOS_LAST_APPLICATIONS nodes, each plus
 * one, 0 for none (the eight octets up to the header's end; zero reads as no entry after the first). TS
 * 31.102 v19.5 clause 5.1.1.1: "the last selected USIM application" is the last of its kind, not of any.
 */
#define H_LAST_APPLICATION 24u

/* Offsets inside a PIN entry. */
#define P_KIND 0u
#define P_KEY_REF 1u
#define P_CONTEXT 2u
#define P_FLAGS 4u
#define P_TRIES_MAX 5u
#define P_TRIES_LEFT 6u
#define P_UNBLOCK_REF 7u
#define P_VALUE 8u

/* An object entry. */
#define O_KIND 0u
#define O_VARIANT 1u
#define O_OWNER 2u
#define O_OPTIONS 4u
#define O_SIZE 6u
#define O_BODY 8u

/* Offsets inside a node. */
#define N_KIND 0u
#define N_FLAGS 1u
#define N_FID 2u
#define N_PARENT 4u
#define N_SFI_MODE 6u
#define N_SFI 7u
#define N_LCS 8u
#define N_ARR_RECORD 9u
#define N_ARR_FID 10u
#define N_SPECIAL 12u
#define N_RECORD_COUNT 13u
#define N_RECORD_LENGTH 14u
#define N_BODY 16u
#define N_SIZE 20u
#define N_LINK 24u
#define N_FIRST_RECORD 26u
/* A BER-TLV EF: b1 set when it has a maximum file size (its body, N_SIZE), then its reserved size. Zero in every other node. */
#define N_BER_FLAGS 27u
#define N_RESERVED 28u
#define BER_HAS_MAXIMUM 0x01u
/*
 * Any other node: N_BER_FLAGS holds the form of its '8B' (TS 102 221 v18.4
 * clause 9.2.7, Table 9.0c), 0 for the plain form; with SE IDs b8 set, b2
 * b1 the number of pairs, b3 the first pair's SE ID and b4 the second's.
 * The first pair's record is N_ARR_RECORD, the second's N_RESERVED.
 */
#define ARR_SE_FORM 0x80u
#define N_ARR_SE_FORM N_BER_FLAGS
#define N_ARR_SE_SECOND N_RESERVED
/* Clause 11.3.0: a length field of four octets at most, so no object above 16 777 215 octets; nor a body. */
#define BER_BODY_MAX 0xFFFFFFu

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFFu);
}

static bool st_read(const urdos_fs *fs, uint32_t at, uint8_t *out, size_t len)
{
    const urdos_storage *s = fs->storage;

    if (len > s->size || at > s->size - len) {
        return false;
    }
    return s->read(s->ctx, at, out, len);
}

static bool st_write(const urdos_fs *fs, uint32_t at, const uint8_t *data, size_t len)
{
    const urdos_storage *s = fs->storage;

    if (s->write == NULL || len > s->size || at > s->size - len) {
        return false;
    }
    return s->write(s->ctx, at, data, len);
}

static uint32_t node_at(urdos_node node)
{
    return HEADER_SIZE + (uint32_t)node * NODE_SIZE;
}

bool urdos_fs_is_directory(uint8_t kind)
{
    return kind == URDOS_FILE_MF || kind == URDOS_FILE_DF || kind == URDOS_FILE_ADF;
}

bool urdos_fs_is_ef(uint8_t kind)
{
    return kind == URDOS_FILE_EF_TRANSPARENT || kind == URDOS_FILE_EF_LINEAR_FIXED || kind == URDOS_FILE_EF_CYCLIC ||
           kind == URDOS_FILE_EF_BER_TLV;
}

/* A node as it is stored: a link is not followed. */
static bool load_node(const urdos_fs *fs, urdos_node node, urdos_file_info *info)
{
    uint8_t raw[NODE_SIZE];

    if (!fs->mounted || node >= fs->node_count || !st_read(fs, node_at(node), raw, sizeof(raw))) {
        return false;
    }
    info->kind = raw[N_KIND];
    info->flags = raw[N_FLAGS];
    info->fid = get16(&raw[N_FID]);
    info->parent = get16(&raw[N_PARENT]);
    info->sfi_mode = raw[N_SFI_MODE];
    info->sfi = raw[N_SFI];
    info->lcs = raw[N_LCS];
    info->arr_record = raw[N_ARR_RECORD];
    info->arr_fid = get16(&raw[N_ARR_FID]);
    info->special = raw[N_SPECIAL];
    info->record_count = raw[N_RECORD_COUNT];
    info->record_length = get16(&raw[N_RECORD_LENGTH]);
    info->body = get32(&raw[N_BODY]);
    info->size = get32(&raw[N_SIZE]);
    info->link = get16(&raw[N_LINK]);
    info->first_record = raw[N_FIRST_RECORD];
    info->reserved = 0u;
    info->max_size = 0u;
    info->arr_se_count = 0u;
    if (info->kind == URDOS_FILE_EF_BER_TLV) {
        info->reserved = get32(&raw[N_RESERVED]);
        info->max_size = ((raw[N_BER_FLAGS] & BER_HAS_MAXIMUM) != 0u) ? info->size : 0u;
    } else if ((raw[N_ARR_SE_FORM] & ARR_SE_FORM) != 0u) {
        info->arr_se_count = (uint8_t)(raw[N_ARR_SE_FORM] & 0x03u);
        info->arr_se_id[0] = (uint8_t)((raw[N_ARR_SE_FORM] >> 2) & 0x01u);
        info->arr_se_id[1] = (uint8_t)((raw[N_ARR_SE_FORM] >> 3) & 0x01u);
        info->arr_se_record[0] = raw[N_ARR_RECORD];
        info->arr_se_record[1] = raw[N_ARR_SE_SECOND];
    }
    return info->kind != URDOS_FILE_NONE;
}

urdos_node urdos_fs_content_owner(const urdos_fs *fs, urdos_node node)
{
    urdos_file_info info;

    if (!load_node(fs, node, &info)) {
        return URDOS_NODE_NONE;
    }
    return ((info.flags & URDOS_FILE_LINK) != 0u) ? info.link : node;
}

bool urdos_fs_info(const urdos_fs *fs, urdos_node node, urdos_file_info *info)
{
    urdos_file_info target;

    if (!load_node(fs, node, info)) {
        return false;
    }
    if ((info->flags & URDOS_FILE_LINK) != 0u && info->kind == URDOS_FILE_DF) {
        /*
         * A DF link (TCA v3.4.1 clause 8.3.5, "linked ADFs/DFs"): its own identifier, life cycle and access rule; its
         * children and its PIN status template are the DF's it names (urdos_fs_children_of, directory_data).
         */
        return load_node(fs, info->link, &target) && target.kind == URDOS_FILE_DF && (target.flags & URDOS_FILE_LINK) == 0u;
    }
    if ((info->flags & URDOS_FILE_LINK) != 0u) {
        /*
         * A linked file has its own identifier, SFI, life cycle and access rule. Structure, size
         * and content are those of the file it links to (TCA v3.4.1 clause 8.3.5, note under the
         * table of parameters).
         */
        if (!load_node(fs, info->link, &target) || !urdos_fs_is_ef(target.kind)) {
            return false;
        }
        info->kind = target.kind;
        info->flags = (uint8_t)(URDOS_FILE_LINK | (target.flags & URDOS_FILE_SHAREABLE));
        info->special = target.special;
        info->record_count = target.record_count;
        info->record_length = target.record_length;
        info->first_record = target.first_record;
        info->body = target.body;
        info->size = target.size;
        info->reserved = target.reserved;
        info->max_size = target.max_size;
    }
    return true;
}

urdos_fs_error urdos_fs_mount(urdos_fs *fs, const urdos_storage *storage)
{
    uint8_t header[HEADER_SIZE];
    uint32_t table_end;

    memset(fs, 0, sizeof(*fs));
    fs->storage = storage;
    if (storage == NULL || storage->read == NULL || storage->size < HEADER_SIZE) {
        return URDOS_FS_ERR_STORAGE;
    }
    if (!st_read(fs, 0u, header, sizeof(header))) {
        return URDOS_FS_ERR_STORAGE;
    }
    if (memcmp(header, MAGIC, sizeof(MAGIC)) != 0 || header[H_VERSION] != FORMAT_VERSION) {
        return URDOS_FS_ERR_FORMAT;
    }
    fs->node_capacity = get16(&header[H_NODE_CAPACITY]);
    fs->node_count = get16(&header[H_NODE_COUNT]);
    fs->data_used = get32(&header[H_DATA_USED]);
    fs->pin_capacity = get16(&header[H_PIN_CAPACITY]);
    fs->pin_count = get16(&header[H_PIN_COUNT]);
    fs->object_capacity = get16(&header[H_OBJECT_CAPACITY]);
    fs->object_count = get16(&header[H_OBJECT_COUNT]);
    fs->pin_start = HEADER_SIZE + (uint32_t)fs->node_capacity * NODE_SIZE;
    fs->object_start = fs->pin_start + (uint32_t)fs->pin_capacity * PIN_SIZE;
    table_end = fs->object_start + (uint32_t)fs->object_capacity * OBJECT_SIZE;
    if (fs->node_capacity == URDOS_NODE_NONE || fs->node_count > fs->node_capacity || fs->pin_capacity > URDOS_PIN_SLOTS ||
        fs->pin_count > fs->pin_capacity || fs->object_capacity > URDOS_OBJECT_SLOTS || fs->object_count > fs->object_capacity ||
        table_end > storage->size || fs->data_used > storage->size - table_end) {
        return URDOS_FS_ERR_FORMAT;
    }
    fs->data_start = table_end;
    fs->mounted = true;
    return URDOS_FS_OK;
}

urdos_fs_error urdos_fs_format(urdos_fs *fs, const urdos_storage *storage, uint16_t node_capacity, uint16_t pin_capacity,
                               uint16_t object_capacity)
{
    uint8_t header[HEADER_SIZE];

    memset(fs, 0, sizeof(*fs));
    fs->storage = storage;
    if (storage == NULL || storage->read == NULL || storage->write == NULL) {
        return URDOS_FS_ERR_STORAGE;
    }
    if (node_capacity == 0u || node_capacity == URDOS_NODE_NONE || pin_capacity > URDOS_PIN_SLOTS ||
        object_capacity > URDOS_OBJECT_SLOTS ||
        storage->size < HEADER_SIZE + (uint32_t)node_capacity * NODE_SIZE + (uint32_t)pin_capacity * PIN_SIZE +
                            (uint32_t)object_capacity * OBJECT_SIZE) {
        return URDOS_FS_ERR_PARAMETER;
    }
    memset(header, 0, sizeof(header));
    memcpy(header, MAGIC, sizeof(MAGIC));
    header[H_VERSION] = FORMAT_VERSION;
    put16(&header[H_NODE_CAPACITY], node_capacity);
    put16(&header[H_PIN_CAPACITY], pin_capacity);
    put16(&header[H_OBJECT_CAPACITY], object_capacity);
    if (!st_write(fs, 0u, header, sizeof(header))) {
        return URDOS_FS_ERR_STORAGE;
    }
    return urdos_fs_mount(fs, storage);
}

uint32_t urdos_fs_used(const urdos_fs *fs)
{
    return fs->mounted ? fs->data_start + fs->data_used : 0u;
}

size_t urdos_fs_last_applications(const urdos_fs *fs, urdos_node out[URDOS_LAST_APPLICATIONS])
{
    urdos_file_info info;
    uint8_t raw[2u * URDOS_LAST_APPLICATIONS];
    size_t count = 0u;
    size_t i;

    if (!fs->mounted || !st_read(fs, H_LAST_APPLICATION, raw, sizeof(raw))) {
        return 0u;
    }
    for (i = 0u; i < URDOS_LAST_APPLICATIONS; i++) {
        uint16_t stored = get16(&raw[2u * i]);
        size_t j;
        bool twice = false;

        /* Only an ADF that is there counts, once: what the bytes hold otherwise is no application. */
        if (stored == 0u || !load_node(fs, (urdos_node)(stored - 1u), &info) || info.kind != URDOS_FILE_ADF) {
            continue;
        }
        for (j = 0u; j < count; j++) {
            twice = twice || out[j] == (urdos_node)(stored - 1u);
        }
        if (!twice) {
            out[count++] = (urdos_node)(stored - 1u);
        }
    }
    return count;
}

urdos_node urdos_fs_last_application(const urdos_fs *fs)
{
    urdos_node list[URDOS_LAST_APPLICATIONS];

    return (urdos_fs_last_applications(fs, list) > 0u) ? list[0] : URDOS_NODE_NONE;
}

/* The list written: `list` in its order, the rest of the entries none. */
static bool put_last_applications(urdos_fs *fs, const urdos_node *list, size_t count)
{
    uint8_t raw[2u * URDOS_LAST_APPLICATIONS];
    size_t i;

    memset(raw, 0, sizeof(raw));
    for (i = 0u; i < count && i < URDOS_LAST_APPLICATIONS; i++) {
        put16(&raw[2u * i], (uint16_t)(list[i] + 1u));
    }
    return st_write(fs, H_LAST_APPLICATION, raw, sizeof(raw));
}

bool urdos_fs_set_last_application(urdos_fs *fs, urdos_node adf)
{
    urdos_node list[URDOS_LAST_APPLICATIONS];
    urdos_node next[URDOS_LAST_APPLICATIONS];
    size_t count;
    size_t kept = 0u;
    size_t i;

    if (!fs->mounted || adf == URDOS_NODE_NONE) {
        return false;
    }
    count = urdos_fs_last_applications(fs, list);
    if (count > 0u && list[0] == adf) {
        return true; /* the value it has writes nothing */
    }
    /* The application to the front, the others after it in their order; the oldest goes when the list is full. */
    next[kept++] = adf;
    for (i = 0u; i < count && kept < URDOS_LAST_APPLICATIONS; i++) {
        if (list[i] != adf) {
            next[kept++] = list[i];
        }
    }
    return put_last_applications(fs, next, kept);
}

urdos_node urdos_fs_mf(const urdos_fs *fs)
{
    urdos_file_info info;

    if (load_node(fs, 0u, &info) && info.kind == URDOS_FILE_MF) {
        return 0u;
    }
    return URDOS_NODE_NONE;
}

uint8_t urdos_fs_sfi(const urdos_file_info *info)
{
    uint8_t sfi;

    if (!urdos_fs_is_ef(info->kind) || info->sfi_mode == URDOS_SFI_NONE) {
        return 0u;
    }
    sfi = (info->sfi_mode == URDOS_SFI_EXPLICIT) ? info->sfi : (uint8_t)(info->fid & 0x1Fu);
    /* Clause 8.3: an SFI is a value from 1 to 30. An identifier whose low bits give another one gives none. */
    return (sfi >= URDOS_SFI_MIN && sfi <= URDOS_SFI_MAX) ? sfi : 0u;
}

urdos_node urdos_fs_children_of(const urdos_fs *fs, urdos_node directory)
{
    urdos_file_info info;

    if (!load_node(fs, directory, &info) || !urdos_fs_is_directory(info.kind)) {
        return URDOS_NODE_NONE;
    }
    /* A link to a link is made to the DF that owns the children (urdos_fs_create): one step is enough. */
    return ((info.flags & URDOS_FILE_LINK) != 0u && info.kind == URDOS_FILE_DF) ? info.link : directory;
}

urdos_node urdos_fs_child(const urdos_fs *fs, urdos_node directory, uint16_t fid)
{
    urdos_file_info info;
    urdos_node node;

    if (!fs->mounted || fid == 0u) {
        return URDOS_NODE_NONE;
    }
    directory = urdos_fs_children_of(fs, directory);
    if (directory == URDOS_NODE_NONE) {
        return URDOS_NODE_NONE;
    }
    for (node = 0u; node < fs->node_count; node++) {
        if (load_node(fs, node, &info) && info.parent == directory && info.kind != URDOS_FILE_ADF && info.fid == fid &&
            info.kind != URDOS_FILE_MF) {
            return node;
        }
    }
    return URDOS_NODE_NONE;
}

urdos_node urdos_fs_child_by_sfi(const urdos_fs *fs, urdos_node directory, uint8_t sfi)
{
    urdos_file_info info;
    urdos_node node;

    if (!fs->mounted || sfi < URDOS_SFI_MIN || sfi > URDOS_SFI_MAX) {
        return URDOS_NODE_NONE;
    }
    directory = urdos_fs_children_of(fs, directory);
    if (directory == URDOS_NODE_NONE) {
        return URDOS_NODE_NONE;
    }
    for (node = 0u; node < fs->node_count; node++) {
        if (load_node(fs, node, &info) && info.parent == directory && urdos_fs_is_ef(info.kind) && urdos_fs_sfi(&info) == sfi) {
            return node;
        }
    }
    return URDOS_NODE_NONE;
}

urdos_node urdos_fs_next_adf(const urdos_fs *fs, urdos_node after)
{
    urdos_file_info info;
    uint32_t node;

    if (!fs->mounted) {
        return URDOS_NODE_NONE;
    }
    for (node = (after == URDOS_NODE_NONE) ? 0u : (uint32_t)after + 1u; node < fs->node_count; node++) {
        if (load_node(fs, (urdos_node)node, &info) && info.kind == URDOS_FILE_ADF) {
            return (urdos_node)node;
        }
    }
    return URDOS_NODE_NONE;
}

urdos_node urdos_fs_previous_adf(const urdos_fs *fs, urdos_node before)
{
    urdos_file_info info;
    uint32_t node;

    if (!fs->mounted) {
        return URDOS_NODE_NONE;
    }
    node = (before == URDOS_NODE_NONE || before > fs->node_count) ? fs->node_count : before;
    while (node > 0u) {
        node--;
        if (load_node(fs, (urdos_node)node, &info) && info.kind == URDOS_FILE_ADF) {
            return (urdos_node)node;
        }
    }
    return URDOS_NODE_NONE;
}

/* A directory keeps, in the content area: name length, name, number of key references, key references. */
static bool directory_data(const urdos_fs *fs, urdos_node node, uint8_t *name, size_t *name_len, uint8_t *refs, size_t *ref_count)
{
    urdos_file_info info;
    uint8_t length;
    uint32_t at;

    *name_len = 0u;
    *ref_count = 0u;
    if (!load_node(fs, node, &info) || !urdos_fs_is_directory(info.kind)) {
        return false;
    }
    /* A DF link has no body: "the settings of the source file for ... pinStatusTemplateDO ... shall be applied" (8.3.5). */
    if ((info.flags & URDOS_FILE_LINK) != 0u && (!load_node(fs, info.link, &info) || info.kind != URDOS_FILE_DF)) {
        return false;
    }
    at = fs->data_start + info.body;
    if (!st_read(fs, at, &length, 1u) || length > URDOS_DF_NAME_MAX) {
        return false;
    }
    if (length > 0u && !st_read(fs, at + 1u, name, length)) {
        return false;
    }
    *name_len = length;
    at += 1u + (uint32_t)length;
    if (!st_read(fs, at, &length, 1u) || length > URDOS_PIN_REFS_MAX) {
        return false;
    }
    if (length > 0u && !st_read(fs, at + 1u, refs, length)) {
        return false;
    }
    *ref_count = length;
    return true;
}

size_t urdos_fs_df_name(const urdos_fs *fs, urdos_node node, uint8_t *out)
{
    uint8_t refs[URDOS_PIN_REFS_MAX];
    size_t name_len;
    size_t ref_count;

    if (!directory_data(fs, node, out, &name_len, refs, &ref_count)) {
        return 0u;
    }
    return name_len;
}

size_t urdos_fs_pin_refs(const urdos_fs *fs, urdos_node node, uint8_t *out)
{
    uint8_t name[URDOS_DF_NAME_MAX];
    size_t name_len;
    size_t ref_count;

    if (!directory_data(fs, node, name, &name_len, out, &ref_count)) {
        return 0u;
    }
    return ref_count;
}

bool urdos_fs_read(const urdos_fs *fs, urdos_node ef, uint32_t offset, uint8_t *out, size_t len)
{
    urdos_file_info info;

    if (!urdos_fs_info(fs, ef, &info) || !urdos_fs_is_ef(info.kind)) {
        return false;
    }
    if (len > info.size || offset > info.size - len) {
        return false;
    }
    return st_read(fs, fs->data_start + info.body + offset, out, len);
}

bool urdos_fs_write(urdos_fs *fs, urdos_node ef, uint32_t offset, const uint8_t *data, size_t len)
{
    urdos_file_info info;

    if (!urdos_fs_info(fs, ef, &info) || !urdos_fs_is_ef(info.kind)) {
        return false;
    }
    if (len > info.size || offset > info.size - len) {
        return false;
    }
    return st_write(fs, fs->data_start + info.body + offset, data, len);
}

static bool record_place(const urdos_fs *fs, urdos_node ef, uint8_t number, urdos_file_info *info, uint32_t *at);

bool urdos_fs_read_record(const urdos_fs *fs, urdos_node ef, uint8_t number, uint8_t *out)
{
    urdos_file_info info;
    uint32_t at;

    if (!record_place(fs, ef, number, &info, &at)) {
        return false;
    }
    return st_read(fs, at, out, info.record_length);
}

static bool fill(const urdos_fs *fs, uint32_t at, uint32_t len, uint8_t value)
{
    uint8_t chunk[64];

    memset(chunk, value, sizeof(chunk));
    while (len > 0u) {
        size_t n = (len > sizeof(chunk)) ? sizeof(chunk) : (size_t)len;

        if (!st_write(fs, at, chunk, n)) {
            return false;
        }
        at += (uint32_t)n;
        len -= (uint32_t)n;
    }
    return true;
}

static bool name_in_use(const urdos_fs *fs, const uint8_t *name, size_t len)
{
    uint8_t other[URDOS_DF_NAME_MAX];
    urdos_node node = URDOS_NODE_NONE;

    for (;;) {
        node = urdos_fs_next_adf(fs, node);
        if (node == URDOS_NODE_NONE) {
            return false;
        }
        if (urdos_fs_df_name(fs, node, other) == len && memcmp(other, name, len) == 0) {
            return true;
        }
    }
}

/* ---- free slots, room, compaction ---- */

/* A node slot whose kind is URDOS_FILE_NONE: freed, or never used below the node count. */
static bool slot_free(const urdos_fs *fs, urdos_node node)
{
    uint8_t kind;

    return st_read(fs, node_at(node) + N_KIND, &kind, 1u) && kind == URDOS_FILE_NONE;
}

/* The slot the next file takes: the lowest freed one, else the next after the count; URDOS_NODE_NONE when full. */
static urdos_node free_slot(const urdos_fs *fs)
{
    urdos_node node;

    /* The MF is always node 0: a file system without one takes the MF there. */
    for (node = 1u; node < fs->node_count; node++) {
        if (slot_free(fs, node)) {
            return node;
        }
    }
    return (fs->node_count < fs->node_capacity) ? fs->node_count : URDOS_NODE_NONE;
}

static uint32_t region_size(const urdos_fs *fs)
{
    return fs->storage->size - fs->data_start;
}

/* Copy `len` octets down from `from` to `to` (to < from), front to back, in the content region. */
static bool move_down(const urdos_fs *fs, uint32_t from, uint32_t to, uint32_t len)
{
    uint8_t chunk[64];
    bool ok = true;

    while (ok && len > 0u) {
        size_t n = (len > sizeof(chunk)) ? sizeof(chunk) : (size_t)len;

        ok = st_read(fs, fs->data_start + from, chunk, n) && st_write(fs, fs->data_start + to, chunk, n);
        from += (uint32_t)n;
        to += (uint32_t)n;
        len -= (uint32_t)n;
    }
    urdos_wipe(chunk, sizeof(chunk));
    return ok;
}

/*
 * The live body with the lowest offset at or above `from`: a node that is not a link, or an object, of a size above 0.
 * Its offset, size and where its offset is stored; false when there is none.
 */
static bool next_body(const urdos_fs *fs, uint32_t from, uint32_t *body, uint32_t *size, uint32_t *field)
{
    uint8_t raw[NODE_SIZE];
    uint32_t node;
    uint32_t object;
    bool found = false;

    for (node = 0u; node < fs->node_count; node++) {
        uint32_t b;
        uint32_t n;

        if (!st_read(fs, node_at((urdos_node)node), raw, NODE_SIZE) || raw[N_KIND] == URDOS_FILE_NONE ||
            (raw[N_FLAGS] & URDOS_FILE_LINK) != 0u) {
            continue;
        }
        b = get32(&raw[N_BODY]);
        n = get32(&raw[N_SIZE]);
        if (n != 0u && b >= from && (!found || b < *body)) {
            *body = b;
            *size = n;
            *field = node_at((urdos_node)node) + N_BODY;
            found = true;
        }
    }
    for (object = 0u; object < fs->object_count; object++) {
        uint32_t b;
        uint32_t n;

        if (!st_read(fs, fs->object_start + object * OBJECT_SIZE, raw, OBJECT_SIZE)) {
            continue;
        }
        b = get32(&raw[O_BODY]);
        n = get16(&raw[O_SIZE]);
        if (n != 0u && b >= from && (!found || b < *body)) {
            *body = b;
            *size = n;
            *field = fs->object_start + object * OBJECT_SIZE + O_BODY;
            found = true;
        }
    }
    return found;
}

/* Copy `len` octets up from `from` to `to` (to > from), back to front, in the content region. */
static bool move_up(const urdos_fs *fs, uint32_t from, uint32_t to, uint32_t len)
{
    uint8_t chunk[64];
    bool ok = true;

    while (ok && len > 0u) {
        size_t n = (len > sizeof(chunk)) ? sizeof(chunk) : (size_t)len;

        len -= (uint32_t)n;
        ok = st_read(fs, fs->data_start + from + len, chunk, n) && st_write(fs, fs->data_start + to + len, chunk, n);
    }
    urdos_wipe(chunk, sizeof(chunk));
    return ok;
}

/* Every live body at or above `from` moved up by `delta`: its offset rewritten. */
static bool shift_offsets(const urdos_fs *fs, uint32_t from, uint32_t delta)
{
    uint8_t raw[NODE_SIZE];
    uint32_t i;

    for (i = 0u; i < fs->node_count; i++) {
        uint32_t at = node_at((urdos_node)i);

        if (!st_read(fs, at, raw, NODE_SIZE)) {
            return false;
        }
        if (raw[N_KIND] != URDOS_FILE_NONE && (raw[N_FLAGS] & URDOS_FILE_LINK) == 0u && get32(&raw[N_SIZE]) != 0u &&
            get32(&raw[N_BODY]) >= from) {
            put32(&raw[N_BODY], get32(&raw[N_BODY]) + delta);
            if (!st_write(fs, at + N_BODY, &raw[N_BODY], 4u)) {
                return false;
            }
        }
    }
    for (i = 0u; i < fs->object_count; i++) {
        uint32_t at = fs->object_start + i * OBJECT_SIZE;

        if (!st_read(fs, at, raw, OBJECT_SIZE)) {
            return false;
        }
        if (get16(&raw[O_SIZE]) != 0u && get32(&raw[O_BODY]) >= from) {
            put32(&raw[O_BODY], get32(&raw[O_BODY]) + delta);
            if (!st_write(fs, at + O_BODY, &raw[O_BODY], 4u)) {
                return false;
            }
        }
    }
    return true;
}

/* The octets of the region live bodies take. */
static uint32_t live_bytes(const urdos_fs *fs)
{
    uint32_t from = 0u;
    uint32_t total = 0u;
    uint32_t body;
    uint32_t size;
    uint32_t field;

    while (next_body(fs, from, &body, &size, &field)) {
        total += size;
        from = body + size;
    }
    return total;
}

/* Move every live body down to the start of the region, in the order of their offsets, and wipe what is left behind. */
static urdos_fs_error compact(urdos_fs *fs)
{
    uint32_t from = 0u;
    uint32_t cursor = 0u;
    uint32_t body;
    uint32_t size;
    uint32_t field;
    uint8_t raw[4];

    while (next_body(fs, from, &body, &size, &field)) {
        if (body != cursor) {
            put32(raw, cursor);
            if (!move_down(fs, body, cursor, size) || !st_write(fs, field, raw, 4u)) {
                return URDOS_FS_ERR_STORAGE;
            }
        }
        /* A body moved lies at or below the one just read: it is not found again. */
        from = body + size;
        cursor += size;
    }
    if (cursor < fs->data_used && !fill(fs, fs->data_start + cursor, fs->data_used - cursor, WIPED)) {
        return URDOS_FS_ERR_STORAGE;
    }
    fs->data_used = cursor;
    put32(raw, fs->data_used);
    return st_write(fs, H_DATA_USED, raw, 4u) ? URDOS_FS_OK : URDOS_FS_ERR_STORAGE;
}

/*
 * The storage's owner asked whether `size` more octets can be promised (a slice shares its pages). What this file
 * system's own gaps hold is room too: on a no they are compacted to the end, where the owner can take the pages back,
 * and it is asked once more. A compaction moves bodies: the caller reads again what it holds of them.
 */
static urdos_fs_error ask_owner(urdos_fs *fs, uint32_t size)
{
    const urdos_storage *storage = fs->storage;

    if (size == 0u || storage->room == NULL || storage->room(storage->ctx, size)) {
        return URDOS_FS_OK;
    }
    if (fs->data_used > live_bytes(fs)) {
        urdos_fs_error error = compact(fs);

        if (error != URDOS_FS_OK) {
            return error;
        }
        if (storage->room(storage->ctx, size)) {
            return URDOS_FS_OK;
        }
    }
    return URDOS_FS_ERR_FULL;
}

/* Room in the region for `size` octets after data_used: compacted when the end has too few. */
static urdos_fs_error region_room(urdos_fs *fs, uint32_t size)
{
    if (size <= region_size(fs) - fs->data_used) {
        return URDOS_FS_OK;
    }
    if (size > region_size(fs) - live_bytes(fs)) {
        return URDOS_FS_ERR_FULL;
    }
    return compact(fs);
}

/* Room for a new body of `size` octets: in the region, and with the storage's owner. */
static urdos_fs_error make_room(urdos_fs *fs, uint32_t size)
{
    urdos_fs_error error = region_room(fs, size);

    return (error != URDOS_FS_OK) ? error : ask_owner(fs, size);
}

urdos_fs_error urdos_fs_compact(urdos_fs *fs)
{
    return compact(fs);
}

uint32_t urdos_fs_room(const urdos_fs *fs)
{
    return fs->mounted ? region_size(fs) - live_bytes(fs) : 0u;
}

/*
 * TS 102 221 v18.4 clause 8.3: "the immediate children of the current DF, the parent DF or the immediate children of the
 * parent DF shall not have the same FID", for whichever DF is current. A new file under `parent` takes part in that set
 * of `parent` (its siblings, checked by the caller, the parent's own parent and that one's children), of itself when
 * it is a DF (its parent), and of each DF beside it (that DF's children and their parent). So its FID differs from the
 * parent's, the grandparent's, every child of the grandparent and every child of a DF beside it. SELECT by FID then
 * never finds another file than the one meant (clause 11.1.1.2's search order). An ADF has no FID of its own and, as
 * the search order has it, no neighbours: neither it nor the MF is a "parent DF" with siblings, nor a DF beside.
 */
bool urdos_fs_fid_collides(const urdos_fs *fs, urdos_node parent, uint16_t fid)
{
    urdos_file_info where;
    urdos_file_info other;
    urdos_file_info above;
    urdos_node grandparent = URDOS_NODE_NONE;
    urdos_node node;

    parent = urdos_fs_children_of(fs, parent);
    if (!load_node(fs, parent, &where)) {
        return false;
    }
    if (urdos_fs_child(fs, parent, fid) != URDOS_NODE_NONE) {
        return true;
    }
    if (where.kind != URDOS_FILE_ADF && where.fid == fid) {
        return true;
    }
    /*
     * The search order of clause 11.1.1.2 goes from a DF to its parent and the DFs beside it; an ADF has no neighbours
     * (Table 8.1, core/src/cmd_select.c) and the MF nothing above it: only a DF's parent and siblings count.
     */
    if (where.kind == URDOS_FILE_DF) {
        grandparent = where.parent;
    }
    for (node = 0u; node < fs->node_count; node++) {
        if (!load_node(fs, node, &other) || other.kind == URDOS_FILE_ADF || other.fid != fid) {
            continue;
        }
        /* The grandparent itself, and its children (the parent's siblings). */
        if (grandparent != URDOS_NODE_NONE && (node == grandparent || other.parent == grandparent)) {
            return true;
        }
        /* A child of a DF beside the new file. */
        if (other.kind != URDOS_FILE_MF && other.parent != parent && load_node(fs, other.parent, &above) &&
            above.kind == URDOS_FILE_DF && above.parent == parent) {
            return true;
        }
    }
    return false;
}

urdos_fs_error urdos_fs_create(urdos_fs *fs, const urdos_file_spec *spec, urdos_node *created)
{
    urdos_file_info parent;
    urdos_file_info target;
    urdos_file_info probe;
    uint8_t raw[NODE_SIZE];
    uint8_t header[4];
    uint8_t blob[2u + URDOS_DF_NAME_MAX + URDOS_PIN_REFS_MAX];
    uint32_t size = 0u;
    uint16_t fid = spec->fid;
    urdos_node link = URDOS_NODE_NONE;
    urdos_node node;
    bool directory = urdos_fs_is_directory(spec->kind);
    bool ef = urdos_fs_is_ef(spec->kind);
    uint8_t flags = spec->shareable ? URDOS_FILE_SHAREABLE : 0u;
    size_t blob_len = 0u;
    /* Under a DF link a file goes where the link's children are: the DF it names. */
    urdos_node where = urdos_fs_children_of(fs, spec->parent);

    if (created != NULL) {
        *created = URDOS_NODE_NONE;
    }
    if (!fs->mounted) {
        return URDOS_FS_ERR_FORMAT;
    }
    if (!directory && !ef) {
        return URDOS_FS_ERR_PARAMETER;
    }
    node = free_slot(fs);
    if (node == URDOS_NODE_NONE) {
        return URDOS_FS_ERR_FULL;
    }

    /* Where the file goes. */
    if (spec->kind == URDOS_FILE_MF) {
        if (fs->node_count != 0u || spec->parent != URDOS_NODE_NONE) {
            return URDOS_FS_ERR_PARENT;
        }
        fid = URDOS_FID_MF;
    } else {
        if (urdos_fs_mf(fs) == URDOS_NODE_NONE || !load_node(fs, where, &parent) || !urdos_fs_is_directory(parent.kind)) {
            return URDOS_FS_ERR_PARENT;
        }
        if (spec->kind == URDOS_FILE_ADF) {
            /* An application is reached by its name; it hangs off the MF and has no identifier of its own. */
            if (parent.kind != URDOS_FILE_MF) {
                return URDOS_FS_ERR_PARENT;
            }
            fid = 0u;
        } else {
            if (fid == 0u || fid == URDOS_FID_MF || fid == URDOS_FID_CURRENT_ADF) {
                return URDOS_FS_ERR_PARAMETER;
            }
            if (urdos_fs_child(fs, where, fid) != URDOS_NODE_NONE) {
                return URDOS_FS_ERR_DUPLICATE_FID;
            }
        }
    }

    /* What it holds. */
    if (directory) {
        uint8_t i;

        if (spec->pin_ref_count > URDOS_PIN_REFS_MAX || (spec->pin_ref_count > 0u && spec->pin_refs == NULL)) {
            return URDOS_FS_ERR_PARAMETER;
        }
        for (i = 0u; i < spec->pin_ref_count; i++) {
            if (spec->pin_refs[i] == 0u) {
                return URDOS_FS_ERR_PARAMETER;
            }
        }
        if (spec->kind == URDOS_FILE_ADF) {
            if (spec->df_name == NULL || spec->df_name_len == 0u || spec->df_name_len > URDOS_DF_NAME_MAX) {
                return URDOS_FS_ERR_PARAMETER;
            }
            if (name_in_use(fs, spec->df_name, spec->df_name_len)) {
                return URDOS_FS_ERR_DUPLICATE_NAME;
            }
            blob[blob_len++] = spec->df_name_len;
            memcpy(&blob[blob_len], spec->df_name, spec->df_name_len);
            blob_len += spec->df_name_len;
        } else {
            if (spec->df_name_len != 0u) {
                return URDOS_FS_ERR_PARAMETER;
            }
            blob[blob_len++] = 0u;
        }
        blob[blob_len++] = spec->pin_ref_count;
        if (spec->pin_ref_count > 0u) {
            memcpy(&blob[blob_len], spec->pin_refs, spec->pin_ref_count);
            blob_len += spec->pin_ref_count;
        }
        size = (uint32_t)blob_len;
        if (spec->link != URDOS_NODE_NONE) {
            /*
             * A DF link (TCA v3.4.1 clause 8.3.5, "Create DF Link"): a DF of its own identifier, life cycle and access
             * rule that names another DF; the PIN status template is the named DF's ("pinStatusTemplateDO ... F (See
             * Note)"), so none of its own. No ADF and no MF is named or made a link: an ADF is reached by its name.
             */
            if (spec->kind != URDOS_FILE_DF || spec->pin_ref_count != 0u || !load_node(fs, spec->link, &target) ||
                target.kind != URDOS_FILE_DF) {
                return URDOS_FS_ERR_LINK;
            }
            link = ((target.flags & URDOS_FILE_LINK) != 0u) ? target.link : spec->link;
            /*
             * No cycle: a link never names the directory it stands in or one above it, so that every path
             * through links ends (register UX-94). The directory it stands in is `where`: under a DF link
             * named as the parent, the DF that link names. The walk is bounded by the node count.
             */
            {
                urdos_node up = where;
                urdos_file_info above;
                unsigned depth;

                for (depth = 0u; depth <= fs->node_count && up != URDOS_NODE_NONE; depth++) {
                    if (up == link) {
                        return URDOS_FS_ERR_LINK;
                    }
                    if (!load_node(fs, up, &above) || above.kind == URDOS_FILE_MF) {
                        break;
                    }
                    up = above.parent;
                }
            }
            flags |= URDOS_FILE_LINK;
            size = 0u;
        }
    } else if (spec->link != URDOS_NODE_NONE) {
        if (!load_node(fs, spec->link, &target) || !urdos_fs_is_ef(target.kind)) {
            return URDOS_FS_ERR_LINK;
        }
        /* A link to a link shares the same content: keep the file that owns it. */
        link = ((target.flags & URDOS_FILE_LINK) != 0u) ? target.link : spec->link;
        flags |= URDOS_FILE_LINK;
    } else if (spec->kind == URDOS_FILE_EF_TRANSPARENT) {
        /*
         * Of size 0 too: TS 102 222 v17.1 clause 6.10.2.1 has a transparent EF resized to '00' be
         * "exactly as if the EF was created with a size set to '00'". A profile package's file of
         * no size is refused by the installation's own rule (TCA v3.4.1 clause 8.3.3, pkg_files.c).
         */
        if (spec->size > 0xFFFFu) {
            return URDOS_FS_ERR_PARAMETER;
        }
        size = spec->size;
    } else if (spec->kind == URDOS_FILE_EF_BER_TLV) {
        /*
         * TS 102 222 v17.1 clause 6.3: the reserved size "cannot be allocated by any other entity",
         * the maximum "shall not be exceeded". The body is the maximum when there is one, else the
         * reserved size; no reservation and no maximum leaves a file that holds nothing.
         */
        if (spec->size > BER_BODY_MAX || spec->max_size > BER_BODY_MAX || (spec->max_size != 0u && spec->max_size < spec->size)) {
            return URDOS_FS_ERR_PARAMETER;
        }
        size = (spec->max_size != 0u) ? spec->max_size : spec->size;
    } else {
        uint16_t longest = (spec->kind == URDOS_FILE_EF_CYCLIC) ? URDOS_CYCLIC_RECORD_LENGTH_MAX : URDOS_RECORD_LENGTH_MAX;

        if (spec->record_length == 0u || spec->record_length > longest || spec->record_count == 0u ||
            spec->record_count > URDOS_RECORDS_MAX) {
            return URDOS_FS_ERR_PARAMETER;
        }
        size = (uint32_t)spec->record_length * spec->record_count;
    }

    if (ef) {
        uint8_t sfi;

        if (spec->sfi_mode > URDOS_SFI_EXPLICIT) {
            return URDOS_FS_ERR_PARAMETER;
        }
        if (spec->sfi_mode == URDOS_SFI_EXPLICIT && (spec->sfi < URDOS_SFI_MIN || spec->sfi > URDOS_SFI_MAX)) {
            return URDOS_FS_ERR_PARAMETER;
        }
        memset(&probe, 0, sizeof(probe));
        probe.kind = spec->kind;
        probe.fid = fid;
        probe.sfi_mode = spec->sfi_mode;
        probe.sfi = spec->sfi;
        sfi = urdos_fs_sfi(&probe);
        if (sfi != 0u && urdos_fs_child_by_sfi(fs, where, sfi) != URDOS_NODE_NONE) {
            return URDOS_FS_ERR_DUPLICATE_SFI;
        }
    }

    if ((flags & URDOS_FILE_LINK) == 0u) {
        urdos_fs_error error = make_room(fs, size);

        if (error != URDOS_FS_OK) {
            return error;
        }
    }

    memset(raw, 0, sizeof(raw));
    raw[N_KIND] = spec->kind;
    raw[N_FLAGS] = flags;
    put16(&raw[N_FID], fid);
    put16(&raw[N_PARENT], (spec->kind == URDOS_FILE_MF) ? URDOS_NODE_NONE : where);
    raw[N_SFI_MODE] = ef ? spec->sfi_mode : (uint8_t)URDOS_SFI_NONE;
    raw[N_SFI] = ef ? spec->sfi : 0u;
    raw[N_LCS] = spec->lcs;
    raw[N_ARR_RECORD] = spec->arr_record;
    put16(&raw[N_ARR_FID], spec->arr_fid);
    if (spec->arr_se_count != 0u) {
        /* Table 9.0c with the SEs of Table 9.0d: one or two pairs, SE 00 and SE 01 at most once each, records from 1. */
        if (spec->kind == URDOS_FILE_EF_BER_TLV || spec->arr_se_count > URDOS_ARR_SE_PAIRS_MAX || spec->arr_se_id[0] > 1u ||
            spec->arr_se_record[0] == 0u || spec->arr_se_record[0] != spec->arr_record ||
            (spec->arr_se_count == 2u && (spec->arr_se_id[1] > 1u || spec->arr_se_id[1] == spec->arr_se_id[0] ||
                                         spec->arr_se_record[1] == 0u))) {
            return URDOS_FS_ERR_PARAMETER;
        }
        raw[N_ARR_SE_FORM] = (uint8_t)(ARR_SE_FORM | spec->arr_se_count | (uint8_t)(spec->arr_se_id[0] << 2) |
                                       ((spec->arr_se_count == 2u) ? (uint8_t)(spec->arr_se_id[1] << 3) : 0u));
        raw[N_ARR_SE_SECOND] = (spec->arr_se_count == 2u) ? spec->arr_se_record[1] : 0u;
    }
    raw[N_SPECIAL] = spec->special;
    put16(&raw[N_LINK], link);
    if ((flags & URDOS_FILE_LINK) == 0u) {
        raw[N_RECORD_COUNT] = (spec->kind == URDOS_FILE_EF_LINEAR_FIXED || spec->kind == URDOS_FILE_EF_CYCLIC) ? spec->record_count : 0u;
        put16(&raw[N_RECORD_LENGTH], raw[N_RECORD_COUNT] != 0u ? spec->record_length : 0u);
        put32(&raw[N_BODY], fs->data_used);
        put32(&raw[N_SIZE], size);
        if (spec->kind == URDOS_FILE_EF_BER_TLV) {
            raw[N_BER_FLAGS] = (spec->max_size != 0u) ? BER_HAS_MAXIMUM : 0u;
            put32(&raw[N_RESERVED], spec->size);
        }
        if (directory) {
            if (!st_write(fs, fs->data_start + fs->data_used, blob, blob_len)) {
                return URDOS_FS_ERR_STORAGE;
            }
        } else if (!fill(fs, fs->data_start + fs->data_used, size, 0xFFu)) {
            return URDOS_FS_ERR_STORAGE;
        }
    }
    if (!st_write(fs, node_at(node), raw, sizeof(raw))) {
        return URDOS_FS_ERR_STORAGE;
    }
    /* The header last: a file counts once its node and its content are written. */
    if ((flags & URDOS_FILE_LINK) == 0u) {
        fs->data_used += size;
    }
    if (node == fs->node_count) {
        fs->node_count = (uint16_t)(node + 1u);
        put16(&header[0], fs->node_count);
        if (!st_write(fs, H_NODE_COUNT, header, 2u)) {
            return URDOS_FS_ERR_STORAGE;
        }
    }
    put32(&header[0], fs->data_used);
    if (!st_write(fs, H_DATA_USED, header, 4u)) {
        return URDOS_FS_ERR_STORAGE;
    }
    if (created != NULL) {
        *created = node;
    }
    return URDOS_FS_OK;
}

/* ---- deletion and resizing ---- */

static uint32_t pin_at(const urdos_fs *fs, urdos_pin pin);

bool urdos_fs_slot_free(const urdos_fs *fs, urdos_node node)
{
    return fs->mounted && node < fs->node_count && slot_free(fs, node);
}

bool urdos_fs_in_tree(const urdos_fs *fs, urdos_node node, urdos_node root)
{
    urdos_file_info info;
    unsigned depth;

    /* A tree is never deeper than its node count: the bound ends the walk on a damaged table. */
    for (depth = 0u; depth <= fs->node_count; depth++) {
        if (node == root) {
            return true;
        }
        if (!load_node(fs, node, &info) || info.kind == URDOS_FILE_MF) {
            return false;
        }
        node = info.parent;
    }
    return false;
}

bool urdos_fs_linked_into(const urdos_fs *fs, urdos_node root)
{
    urdos_file_info info;
    urdos_node node;

    for (node = 0u; node < fs->node_count; node++) {
        if (load_node(fs, node, &info) && (info.flags & (URDOS_FILE_LINK | URDOS_FILE_SHARES_PINS)) != 0u &&
            urdos_fs_in_tree(fs, info.link, root) && !urdos_fs_in_tree(fs, node, root)) {
            return true;
        }
    }
    return false;
}

/* The flag a node of a tree carries between its marking and its freeing, inside one deletion. */
#define DOOMED 0x80u

static bool free_node(urdos_fs *fs, urdos_node node)
{
    uint8_t raw[NODE_SIZE];
    bool ok;

    if (!st_read(fs, node_at(node), raw, NODE_SIZE)) {
        return false;
    }
    ok = (raw[N_FLAGS] & URDOS_FILE_LINK) != 0u || fill(fs, fs->data_start + get32(&raw[N_BODY]), get32(&raw[N_SIZE]), WIPED);
    memset(raw, 0, sizeof(raw));
    return ok && st_write(fs, node_at(node), raw, NODE_SIZE);
}

urdos_fs_error urdos_fs_delete(urdos_fs *fs, urdos_node root)
{
    urdos_file_info info;
    uint8_t raw[OBJECT_SIZE];
    uint8_t flags;
    urdos_node node;
    uint32_t i;

    if (!load_node(fs, root, &info)) {
        return URDOS_FS_ERR_PARAMETER;
    }
    if (info.kind == URDOS_FILE_MF) {
        return URDOS_FS_ERR_PARENT;
    }
    if (urdos_fs_linked_into(fs, root)) {
        return URDOS_FS_ERR_LINK;
    }
    /* What hangs on the tree goes first, while its nodes still say where they are. */
    for (i = 0u; i < fs->object_count; i++) {
        if (st_read(fs, fs->object_start + i * OBJECT_SIZE, raw, OBJECT_SIZE) && get16(&raw[O_SIZE]) != 0u &&
            urdos_fs_in_tree(fs, get16(&raw[O_OWNER]), root)) {
            if (!fill(fs, fs->data_start + get32(&raw[O_BODY]), get16(&raw[O_SIZE]), WIPED)) {
                return URDOS_FS_ERR_STORAGE;
            }
            memset(raw, 0, sizeof(raw));
            if (!st_write(fs, fs->object_start + i * OBJECT_SIZE, raw, OBJECT_SIZE)) {
                return URDOS_FS_ERR_STORAGE;
            }
        }
    }
    for (i = 0u; i < fs->pin_count; i++) {
        urdos_pin_info pin;

        if (urdos_fs_pin_info(fs, (urdos_pin)i, &pin) && urdos_fs_in_tree(fs, pin.context, root)) {
            uint8_t empty[PIN_SIZE];

            memset(empty, 0, sizeof(empty));
            if (!st_write(fs, pin_at(fs, (urdos_pin)i), empty, sizeof(empty))) {
                return URDOS_FS_ERR_STORAGE;
            }
        }
    }
    {
        urdos_node list[URDOS_LAST_APPLICATIONS];
        urdos_node kept[URDOS_LAST_APPLICATIONS];
        size_t count = urdos_fs_last_applications(fs, list);
        size_t left = 0u;
        size_t k;

        /* An application of the tree leaves the list of the last active ones: its node is free for the next file. */
        for (k = 0u; k < count; k++) {
            if (!urdos_fs_in_tree(fs, list[k], root)) {
                kept[left++] = list[k];
            }
        }
        if (left != count && !put_last_applications(fs, kept, left)) {
            return URDOS_FS_ERR_STORAGE;
        }
    }
    /* The tree is marked while every parent is there, then freed. */
    for (node = 0u; node < fs->node_count; node++) {
        if (urdos_fs_in_tree(fs, node, root)) {
            if (!st_read(fs, node_at(node) + N_FLAGS, &flags, 1u)) {
                return URDOS_FS_ERR_STORAGE;
            }
            flags |= DOOMED;
            if (!st_write(fs, node_at(node) + N_FLAGS, &flags, 1u)) {
                return URDOS_FS_ERR_STORAGE;
            }
        }
    }
    for (node = 0u; node < fs->node_count; node++) {
        if (st_read(fs, node_at(node) + N_KIND, raw, 2u) && raw[0] != URDOS_FILE_NONE && (raw[1] & DOOMED) != 0u &&
            !free_node(fs, node)) {
            return URDOS_FS_ERR_STORAGE;
        }
    }
    return URDOS_FS_OK;
}

/* The body of `owner` (`info` as loaded) to `size` octets: the octets kept unchanged, new ones 'FF', removed ones wiped. */
static urdos_fs_error change_body(urdos_fs *fs, urdos_node owner, urdos_file_info *info_in, uint32_t size, uint32_t *body_out)
{
    urdos_file_info info = *info_in;
    uint8_t raw[4];
    uint32_t old_size;
    uint32_t body;

    old_size = info.size;
    body = info.body;
    if (size < old_size) {
        /* What goes is wiped where it is; the hole is the compaction's. */
        if (!fill(fs, fs->data_start + body + size, old_size - size, WIPED)) {
            return URDOS_FS_ERR_STORAGE;
        }
    } else if (size > old_size) {
        /* The owner first: its answer may come with a compaction, after which the body is somewhere else. */
        urdos_fs_error asked = (size - old_size > region_size(fs) - live_bytes(fs)) ? URDOS_FS_ERR_FULL : ask_owner(fs, size - old_size);

        if (asked != URDOS_FS_OK) {
            return asked;
        }
        if (!load_node(fs, owner, &info)) {
            return URDOS_FS_ERR_STORAGE;
        }
        body = info.body;
        if (old_size == 0u) {
            /* An empty body has no place a compaction keeps: it starts again at the end. */
            urdos_fs_error error = region_room(fs, size);

            if (error != URDOS_FS_OK) {
                return error;
            }
            body = fs->data_used;
            if (!fill(fs, fs->data_start + body, size, 0xFFu)) {
                return URDOS_FS_ERR_STORAGE;
            }
            fs->data_used += size;
        } else if (body + old_size == fs->data_used && size - old_size <= region_size(fs) - fs->data_used) {
            /* The last body grows where it is. */
            if (!fill(fs, fs->data_start + body + old_size, size - old_size, 0xFFu)) {
                return URDOS_FS_ERR_STORAGE;
            }
            fs->data_used += size - old_size;
        } else {
            uint32_t delta = size - old_size;
            uint32_t above;
            urdos_fs_error error;

            if (delta > region_size(fs) - live_bytes(fs)) {
                return URDOS_FS_ERR_FULL;
            }
            /*
             * Compacted, then what lies above the body moved up by the growth: the body grows where it is and is never
             * held twice, so the whole room is there for it.
             */
            error = compact(fs);
            if (error != URDOS_FS_OK) {
                return error;
            }
            if (!load_node(fs, owner, &info)) {
                return URDOS_FS_ERR_STORAGE;
            }
            body = info.body;
            above = body + old_size;
            if (above > fs->data_used || !move_up(fs, above, above + delta, fs->data_used - above) || !shift_offsets(fs, above, delta) ||
                !fill(fs, fs->data_start + above, delta, 0xFFu)) {
                return URDOS_FS_ERR_STORAGE;
            }
            fs->data_used += delta;
        }
        put32(raw, fs->data_used);
        if (!st_write(fs, H_DATA_USED, raw, 4u)) {
            return URDOS_FS_ERR_STORAGE;
        }
    }
    *body_out = body;
    return URDOS_FS_OK;
}

urdos_fs_error urdos_fs_resize(urdos_fs *fs, urdos_node ef, uint32_t size)
{
    urdos_file_info info;
    uint8_t raw[NODE_SIZE];
    urdos_node owner = urdos_fs_content_owner(fs, ef);
    uint32_t records = 0u;
    uint32_t body;
    urdos_fs_error error;

    if (owner == URDOS_NODE_NONE || !load_node(fs, owner, &info)) {
        return URDOS_FS_ERR_PARAMETER;
    }
    if (info.kind == URDOS_FILE_EF_TRANSPARENT) {
        if (size > 0xFFFFu) {
            return URDOS_FS_ERR_PARAMETER;
        }
    } else if (info.kind == URDOS_FILE_EF_LINEAR_FIXED) {
        if (info.record_length == 0u || size % info.record_length != 0u) {
            return URDOS_FS_ERR_PARAMETER;
        }
        records = size / info.record_length;
        if (records == 0u || records > URDOS_RECORDS_MAX) {
            return URDOS_FS_ERR_PARAMETER;
        }
    } else {
        return URDOS_FS_ERR_PARAMETER;
    }
    error = change_body(fs, owner, &info, size, &body);
    if (error != URDOS_FS_OK) {
        return error;
    }
    if (!st_read(fs, node_at(owner), raw, NODE_SIZE)) {
        return URDOS_FS_ERR_STORAGE;
    }
    put32(&raw[N_BODY], body);
    put32(&raw[N_SIZE], size);
    if (info.kind == URDOS_FILE_EF_LINEAR_FIXED) {
        raw[N_RECORD_COUNT] = (uint8_t)records;
    }
    return st_write(fs, node_at(owner), raw, NODE_SIZE) ? URDOS_FS_OK : URDOS_FS_ERR_STORAGE;
}

urdos_fs_error urdos_fs_resize_ber(urdos_fs *fs, urdos_node ef, uint32_t body_size, uint32_t reserved, bool has_maximum)
{
    urdos_file_info info;
    uint8_t raw[NODE_SIZE];
    urdos_node owner = urdos_fs_content_owner(fs, ef);
    uint32_t body;
    urdos_fs_error error;

    if (owner == URDOS_NODE_NONE || !load_node(fs, owner, &info) || info.kind != URDOS_FILE_EF_BER_TLV) {
        return URDOS_FS_ERR_PARAMETER;
    }
    /* TS 102 222 v17.1 clause 6.3: the maximum not below the reserved size; clause 11.3.0 of TS 102 221 v18.4 for the bound. */
    if (body_size > BER_BODY_MAX || reserved > body_size) {
        return URDOS_FS_ERR_PARAMETER;
    }
    error = change_body(fs, owner, &info, body_size, &body);
    if (error != URDOS_FS_OK) {
        return error;
    }
    if (!st_read(fs, node_at(owner), raw, NODE_SIZE)) {
        return URDOS_FS_ERR_STORAGE;
    }
    put32(&raw[N_BODY], body);
    put32(&raw[N_SIZE], body_size);
    put32(&raw[N_RESERVED], reserved);
    raw[N_BER_FLAGS] = has_maximum ? BER_HAS_MAXIMUM : 0u;
    return st_write(fs, node_at(owner), raw, NODE_SIZE) ? URDOS_FS_OK : URDOS_FS_ERR_STORAGE;
}

static uint32_t pin_at(const urdos_fs *fs, urdos_pin pin)
{
    return fs->pin_start + (uint32_t)pin * PIN_SIZE;
}

bool urdos_fs_pin_info(const urdos_fs *fs, urdos_pin pin, urdos_pin_info *info)
{
    uint8_t raw[PIN_SIZE];

    /* A freed slot (kind 0, a deletion's) holds no PIN. */
    if (!fs->mounted || pin >= fs->pin_count || !st_read(fs, pin_at(fs, pin), raw, sizeof(raw)) || raw[P_KIND] == 0u) {
        return false;
    }
    info->kind = raw[P_KIND];
    info->key_ref = raw[P_KEY_REF];
    info->context = get16(&raw[P_CONTEXT]);
    info->flags = raw[P_FLAGS];
    info->tries_max = raw[P_TRIES_MAX];
    info->tries_left = raw[P_TRIES_LEFT];
    info->unblock_ref = raw[P_UNBLOCK_REF];
    memcpy(info->value, &raw[P_VALUE], URDOS_PIN_VALUE_SIZE);
    return true;
}

static urdos_pin pin_in(const urdos_fs *fs, uint8_t kind, uint8_t key_ref, urdos_node directory)
{
    urdos_pin_info info;
    urdos_pin pin;

    for (pin = 0u; pin < fs->pin_count; pin++) {
        if (urdos_fs_pin_info(fs, pin, &info) && info.kind == kind && info.key_ref == key_ref && info.context == directory) {
            return pin;
        }
    }
    return URDOS_PIN_NONE;
}

urdos_pin urdos_fs_pin_find(const urdos_fs *fs, uint8_t kind, uint8_t key_ref, urdos_node directory)
{
    urdos_file_info info;
    urdos_pin pin;
    unsigned depth;

    /* A tree is never deeper than its node count: the bound ends the walk on a damaged table. */
    for (depth = 0u; depth <= fs->node_count; depth++) {
        urdos_file_info own;
        urdos_node context;

        if (!load_node(fs, directory, &info) || !urdos_fs_is_directory(info.kind)) {
            return URDOS_PIN_NONE;
        }
        /* A DF link's PINs are those of the DF it names; the walk goes on above the link. */
        context = urdos_fs_children_of(fs, directory);
        pin = pin_in(fs, kind, key_ref, context);
        /* A directory that shares the PINs of another finds them there (TCA v3.4.1 clause 8.5.1, pinCodes filePath). */
        if (pin == URDOS_PIN_NONE && load_node(fs, context, &own) && (own.flags & URDOS_FILE_SHARES_PINS) != 0u) {
            pin = pin_in(fs, kind, key_ref, own.link);
        }
        if (pin != URDOS_PIN_NONE || info.kind == URDOS_FILE_MF) {
            return pin;
        }
        directory = info.parent;
    }
    return URDOS_PIN_NONE;
}

urdos_fs_error urdos_fs_share_pins(urdos_fs *fs, urdos_node directory, urdos_node source)
{
    urdos_file_info info;
    urdos_file_info from;
    urdos_pin_info pin;
    uint8_t raw[NODE_SIZE];
    urdos_pin i;

    if (!load_node(fs, directory, &info) || !load_node(fs, source, &from) || directory == source) {
        return URDOS_FS_ERR_PARAMETER;
    }
    /* Two directories that are files of their own, a DF or an ADF each; the MF's PINs are every directory's already. */
    if ((info.kind != URDOS_FILE_DF && info.kind != URDOS_FILE_ADF) || (from.kind != URDOS_FILE_DF && from.kind != URDOS_FILE_ADF) ||
        ((info.flags | from.flags) & URDOS_FILE_LINK) != 0u) {
        return URDOS_FS_ERR_PARENT;
    }
    /* "The use of this PE shall be unique for one PIN Context": shared once, and only by a directory without codes of its own. */
    if ((info.flags & URDOS_FILE_SHARES_PINS) != 0u) {
        return URDOS_FS_ERR_DUPLICATE_FID;
    }
    for (i = 0u; i < fs->pin_count; i++) {
        if (urdos_fs_pin_info(fs, i, &pin) && pin.context == directory) {
            return URDOS_FS_ERR_DUPLICATE_FID;
        }
    }
    /* A source that shares another's shares that one's: the PINs have one home. */
    if ((from.flags & URDOS_FILE_SHARES_PINS) != 0u) {
        source = from.link;
    }
    if (!st_read(fs, node_at(directory), raw, NODE_SIZE)) {
        return URDOS_FS_ERR_STORAGE;
    }
    raw[N_FLAGS] = (uint8_t)(raw[N_FLAGS] | URDOS_FILE_SHARES_PINS);
    put16(&raw[N_LINK], source);
    return st_write(fs, node_at(directory) + N_FLAGS, &raw[N_FLAGS], 1u) && st_write(fs, node_at(directory) + N_LINK, &raw[N_LINK], 2u)
               ? URDOS_FS_OK
               : URDOS_FS_ERR_STORAGE;
}

bool urdos_fs_terminated(const urdos_fs *fs, urdos_node node)
{
    urdos_file_info info;
    unsigned depth;

    for (depth = 0u; depth <= fs->node_count; depth++) {
        if (!load_node(fs, node, &info)) {
            return false;
        }
        if (URDOS_LCS_IS_TERMINATED(info.lcs)) {
            return true;
        }
        if (info.kind == URDOS_FILE_MF) {
            return false;
        }
        node = info.parent;
    }
    return false;
}

bool urdos_fs_terminated_above(const urdos_fs *fs, urdos_node node)
{
    urdos_file_info info;

    return load_node(fs, node, &info) && info.kind != URDOS_FILE_MF && urdos_fs_terminated(fs, info.parent);
}

urdos_fs_error urdos_fs_pin_create(urdos_fs *fs, const urdos_pin_info *pin)
{
    urdos_file_info context;
    urdos_pin slot;
    uint8_t raw[PIN_SIZE];
    uint8_t header[2];

    if (!fs->mounted) {
        return URDOS_FS_ERR_FORMAT;
    }
    if (pin->kind != URDOS_SECRET_PIN && pin->kind != URDOS_SECRET_PUK) {
        return URDOS_FS_ERR_PARAMETER;
    }
    if (pin->key_ref == 0u || pin->tries_max == 0u || pin->tries_max > 15u || pin->tries_left > pin->tries_max ||
        (pin->key_ref == URDOS_KEY_REF_UNIVERSAL_PIN && (pin->kind != URDOS_SECRET_PIN || pin->context != urdos_fs_mf(fs)))) {
        /* The universal PIN belongs to no application (TS 102 221 v18.4 clause 9.4.1): a PIN of the MF, and no PUK by its number. */
        /* '63 CX' reports what is left in one hexadecimal digit (Table 10.9). */
        return URDOS_FS_ERR_PARAMETER;
    }
    if (!load_node(fs, pin->context, &context) || !urdos_fs_is_directory(context.kind)) {
        return URDOS_FS_ERR_PARENT;
    }
    if (pin_in(fs, pin->kind, pin->key_ref, pin->context) != URDOS_PIN_NONE) {
        return URDOS_FS_ERR_DUPLICATE_FID;
    }
    /* A freed slot is taken again, the lowest first; else the next after the count. */
    for (slot = 0u; slot < fs->pin_count; slot++) {
        uint8_t kind;

        if (st_read(fs, pin_at(fs, slot) + P_KIND, &kind, 1u) && kind == 0u) {
            break;
        }
    }
    if (slot == fs->pin_count && fs->pin_count >= fs->pin_capacity) {
        return URDOS_FS_ERR_FULL;
    }
    memset(raw, 0, sizeof(raw));
    raw[P_KIND] = pin->kind;
    raw[P_KEY_REF] = pin->key_ref;
    put16(&raw[P_CONTEXT], pin->context);
    raw[P_FLAGS] = (pin->kind == URDOS_SECRET_PIN) ? pin->flags : 0u;
    raw[P_TRIES_MAX] = pin->tries_max;
    raw[P_TRIES_LEFT] = pin->tries_left;
    raw[P_UNBLOCK_REF] = (pin->kind == URDOS_SECRET_PIN) ? pin->unblock_ref : 0u;
    memcpy(&raw[P_VALUE], pin->value, URDOS_PIN_VALUE_SIZE);
    if (!st_write(fs, pin_at(fs, slot), raw, sizeof(raw))) {
        return URDOS_FS_ERR_STORAGE;
    }
    if (slot == fs->pin_count) {
        fs->pin_count++;
        put16(header, fs->pin_count);
        if (!st_write(fs, H_PIN_COUNT, header, 2u)) {
            return URDOS_FS_ERR_STORAGE;
        }
    }
    return URDOS_FS_OK;
}

/* The slot of a record in the content of its file, or false when the file has no such record. */
static bool record_place(const urdos_fs *fs, urdos_node ef, uint8_t number, urdos_file_info *info, uint32_t *at)
{
    uint32_t slot;

    if (!urdos_fs_info(fs, ef, info)) {
        return false;
    }
    if (info->kind != URDOS_FILE_EF_LINEAR_FIXED && info->kind != URDOS_FILE_EF_CYCLIC) {
        return false;
    }
    if (number == 0u || number > info->record_count) {
        return false;
    }
    slot = (uint32_t)(number - 1u);
    if (info->kind == URDOS_FILE_EF_CYCLIC) {
        /* Clause 8.2.2.3: record 1 is the newest; the slots form a ring. */
        slot = (slot + info->first_record) % info->record_count;
    }
    *at = fs->data_start + info->body + slot * info->record_length;
    return true;
}

bool urdos_fs_write_record(urdos_fs *fs, urdos_node ef, uint8_t number, const uint8_t *data)
{
    urdos_file_info info;
    uint32_t at;

    if (!record_place(fs, ef, number, &info, &at)) {
        return false;
    }
    return st_write(fs, at, data, info.record_length);
}

bool urdos_fs_set_lcs(urdos_fs *fs, urdos_node node, uint8_t lcs)
{
    urdos_file_info info;

    if (!load_node(fs, node, &info)) {
        return false;
    }
    return st_write(fs, node_at(node) + N_LCS, &lcs, 1u);
}

bool urdos_fs_cyclic_write(urdos_fs *fs, urdos_node ef, const uint8_t *data)
{
    urdos_file_info info;
    urdos_file_info stored;
    urdos_node owner;
    uint32_t at;
    uint8_t first;

    if (!urdos_fs_info(fs, ef, &info) || info.kind != URDOS_FILE_EF_CYCLIC || info.record_count == 0u) {
        return false;
    }
    /* The oldest record is the last one. */
    if (!record_place(fs, ef, info.record_count, &info, &at) || !st_write(fs, at, data, info.record_length)) {
        return false;
    }
    /* The numbering lives in the node of the file that owns the content. */
    owner = ((info.flags & URDOS_FILE_LINK) != 0u) ? info.link : ef;
    if (!load_node(fs, owner, &stored)) {
        return false;
    }
    first = (uint8_t)((stored.first_record + stored.record_count - 1u) % stored.record_count);
    return st_write(fs, node_at(owner) + N_FIRST_RECORD, &first, 1u);
}

bool urdos_fs_pin_update(urdos_fs *fs, urdos_pin pin, const urdos_pin_info *info)
{
    uint8_t raw[PIN_SIZE];

    if (!fs->mounted || pin >= fs->pin_count || !st_read(fs, pin_at(fs, pin), raw, sizeof(raw)) || raw[P_KIND] == 0u) {
        return false;
    }
    if (info->tries_left > raw[P_TRIES_MAX]) {
        return false;
    }
    /* Kind, key reference, context, the limit and the PUK reference are fixed at creation. */
    raw[P_FLAGS] = (raw[P_KIND] == URDOS_SECRET_PIN) ? info->flags : 0u;
    raw[P_TRIES_LEFT] = info->tries_left;
    memcpy(&raw[P_VALUE], info->value, URDOS_PIN_VALUE_SIZE);
    return st_write(fs, pin_at(fs, pin), raw, sizeof(raw));
}

/* ---- objects that are no files ---- */

static uint32_t object_at(const urdos_fs *fs, urdos_object object)
{
    return fs->object_start + (uint32_t)object * OBJECT_SIZE;
}

static bool load_object(const urdos_fs *fs, urdos_object object, urdos_object_info *info, uint32_t *body)
{
    uint8_t raw[OBJECT_SIZE];

    if (!fs->mounted || object >= fs->object_count || !st_read(fs, object_at(fs, object), raw, sizeof(raw))) {
        return false;
    }
    info->kind = raw[O_KIND];
    info->variant = raw[O_VARIANT];
    info->owner = get16(&raw[O_OWNER]);
    info->options = raw[O_OPTIONS];
    info->size = get16(&raw[O_SIZE]);
    *body = get32(&raw[O_BODY]);
    /* An entry whose content is not inside what the image has written is no object. */
    if (info->size == 0u || info->size > URDOS_OBJECT_SIZE_MAX || *body > fs->data_used || info->size > fs->data_used - *body) {
        return false;
    }
    return true;
}

bool urdos_fs_object_info(const urdos_fs *fs, urdos_object object, urdos_object_info *info)
{
    uint32_t body;

    return load_object(fs, object, info, &body);
}

urdos_object urdos_fs_object_find(const urdos_fs *fs, uint8_t kind, urdos_node owner)
{
    urdos_object_info info;
    urdos_object object;
    uint32_t body;

    if (!fs->mounted) {
        return URDOS_OBJECT_NONE;
    }
    for (object = 0u; object < fs->object_count; object++) {
        if (load_object(fs, object, &info, &body) && info.kind == kind && info.owner == owner) {
            return object;
        }
    }
    return URDOS_OBJECT_NONE;
}

urdos_object urdos_fs_object_find_variant(const urdos_fs *fs, uint8_t kind, urdos_node owner, uint8_t variant)
{
    urdos_object_info info;
    urdos_object object;
    uint32_t body;

    if (!fs->mounted) {
        return URDOS_OBJECT_NONE;
    }
    for (object = 0u; object < fs->object_count; object++) {
        if (load_object(fs, object, &info, &body) && info.kind == kind && info.owner == owner && info.variant == variant) {
            return object;
        }
    }
    return URDOS_OBJECT_NONE;
}

/* The kinds that an MF holds several of, by their variant. */
static bool by_variant(uint8_t kind)
{
    return kind == URDOS_OBJECT_SD || kind == URDOS_OBJECT_KEYSET || kind == URDOS_OBJECT_RFM || kind == URDOS_OBJECT_EUICC_KEY
           || kind == URDOS_OBJECT_KEYSET_SCP03 || kind == URDOS_OBJECT_SD_STORE || kind == URDOS_OBJECT_SD_INSTALL
           || kind == URDOS_OBJECT_SD_KEY || kind == URDOS_OBJECT_SC484_KEY || kind == URDOS_OBJECT_SC484_MASTER
           || kind == URDOS_OBJECT_OTA_COUNTERS || kind == URDOS_OBJECT_ARA || kind == URDOS_OBJECT_ARA_RULES
           /* The SEMS Application's records on the platform's MF (urdos/sems.h). */
           || kind == URDOS_OBJECT_SEMS || kind == URDOS_OBJECT_SEMS_CERT || kind == URDOS_OBJECT_SEMS_OWNER || kind == URDOS_OBJECT_SEMS_STATUS
           /* The PERSO block's record. */
           || kind == URDOS_OBJECT_SEMS_PERSO;
}

bool urdos_fs_object_write(urdos_fs *fs, urdos_object object, uint16_t offset, const uint8_t *data, uint16_t len)
{
    urdos_object_info info;
    uint32_t body;

    if (!load_object(fs, object, &info, &body) || offset > info.size || len > info.size - offset) {
        return false;
    }
    return st_write(fs, fs->data_start + body + offset, data, len);
}

bool urdos_fs_object_read(const urdos_fs *fs, urdos_object object, uint8_t *out, uint16_t len)
{
    urdos_object_info info;
    uint32_t body;

    if (!load_object(fs, object, &info, &body) || len > info.size) {
        return false;
    }
    return st_read(fs, fs->data_start + body, out, len);
}

bool urdos_fs_object_read_at(const urdos_fs *fs, urdos_object object, uint16_t offset, uint8_t *out, uint16_t len)
{
    urdos_object_info info;
    uint32_t body;

    if (!load_object(fs, object, &info, &body) || offset > info.size || len > info.size - offset) {
        return false;
    }
    return st_read(fs, fs->data_start + body + offset, out, len);
}

urdos_fs_error urdos_fs_object_create(urdos_fs *fs, const urdos_object_info *info, const uint8_t *data)
{
    urdos_file_info owner;
    urdos_object slot;
    uint8_t raw[OBJECT_SIZE];
    uint8_t header[4];

    if (!fs->mounted) {
        return URDOS_FS_ERR_FORMAT;
    }
    if ((info->kind != URDOS_OBJECT_AKA && info->kind != URDOS_OBJECT_SQN && info->kind != URDOS_OBJECT_AUTH_COUNT &&
         info->kind != URDOS_OBJECT_SEED && info->kind != URDOS_OBJECT_SECURITY && info->kind != URDOS_OBJECT_TEST_CONFIG &&
         info->kind != URDOS_OBJECT_SSIM_EAP && info->kind != URDOS_OBJECT_EAP_REAUTH && info->kind != URDOS_OBJECT_GBA &&
         info->kind != URDOS_OBJECT_LKE && info->kind != URDOS_OBJECT_MBMS_MUK && info->kind != URDOS_OBJECT_MBMS_MSK && !by_variant(info->kind)) ||
        info->size == 0u || info->size > URDOS_OBJECT_SIZE_MAX || data == NULL) {
        return URDOS_FS_ERR_PARAMETER;
    }
    /*
     * What belongs to an application hangs on its ADF; the count of a whole profile, the card's seed, the test
     * configuration state and the profile's security domains, key sets and RFM instances on the MF; a file's own
     * security attributes on the file, whatever it is.
     */
    if (!load_node(fs, info->owner, &owner) ||
        (info->kind != URDOS_OBJECT_SECURITY &&
         owner.kind != ((info->kind == URDOS_OBJECT_AUTH_COUNT || info->kind == URDOS_OBJECT_SEED || info->kind == URDOS_OBJECT_TEST_CONFIG ||
                         by_variant(info->kind))
                            ? URDOS_FILE_MF
                            : URDOS_FILE_ADF))) {
        return URDOS_FS_ERR_PARENT;
    }
    /* Clause 11.1.1.4.7: '8C' or 'AB', nothing else is an attribute a file keeps of its own. */
    if (info->kind == URDOS_OBJECT_SECURITY && info->variant != URDOS_TAG_SECURITY_COMPACT && info->variant != URDOS_TAG_SECURITY_EXPANDED) {
        return URDOS_FS_ERR_PARAMETER;
    }
    /* An application's Ks_local keys are told apart by their slot, as the MF's kinds by variant. */
    /* So are an application's MBMS keys (urdos/mbms.h). */
    if (((by_variant(info->kind) || info->kind == URDOS_OBJECT_LKE || info->kind == URDOS_OBJECT_MBMS_MUK || info->kind == URDOS_OBJECT_MBMS_MSK)
             ? urdos_fs_object_find_variant(fs, info->kind, info->owner, info->variant)
                                                                     : urdos_fs_object_find(fs, info->kind, info->owner)) != URDOS_OBJECT_NONE) {
        return URDOS_FS_ERR_DUPLICATE_FID;
    }
    /* A freed entry is taken again, the lowest first; else the next after the count. */
    for (slot = 0u; slot < fs->object_count; slot++) {
        uint8_t size[2];

        if (st_read(fs, object_at(fs, slot) + O_SIZE, size, 2u) && get16(size) == 0u) {
            break;
        }
    }
    if (slot == fs->object_count && fs->object_count >= fs->object_capacity) {
        return URDOS_FS_ERR_FULL;
    }
    {
        urdos_fs_error error = make_room(fs, info->size);

        if (error != URDOS_FS_OK) {
            return error;
        }
    }
    /* The content, then the entry that names it, then the two counters: an entry never names content that is not there. */
    if (!st_write(fs, fs->data_start + fs->data_used, data, info->size)) {
        return URDOS_FS_ERR_STORAGE;
    }
    memset(raw, 0, sizeof(raw));
    raw[O_KIND] = info->kind;
    raw[O_VARIANT] = info->variant;
    put16(&raw[O_OWNER], info->owner);
    raw[O_OPTIONS] = info->options;
    put16(&raw[O_SIZE], info->size);
    put32(&raw[O_BODY], fs->data_used);
    if (!st_write(fs, object_at(fs, slot), raw, sizeof(raw))) {
        return URDOS_FS_ERR_STORAGE;
    }
    put32(header, fs->data_used + info->size);
    if (!st_write(fs, H_DATA_USED, header, 4u)) {
        return URDOS_FS_ERR_STORAGE;
    }
    fs->data_used += info->size;
    if (slot == fs->object_count) {
        put16(header, (uint16_t)(fs->object_count + 1u));
        if (!st_write(fs, H_OBJECT_COUNT, header, 2u)) {
            return URDOS_FS_ERR_STORAGE;
        }
        fs->object_count++;
    }
    return URDOS_FS_OK;
}

urdos_fs_error urdos_fs_object_delete(urdos_fs *fs, urdos_object object)
{
    urdos_object_info info;
    uint8_t raw[OBJECT_SIZE];
    uint32_t body;

    if (!load_object(fs, object, &info, &body)) {
        return URDOS_FS_ERR_PARAMETER;
    }
    /* Wiped where it lies before its entry goes (TS 102 222 v17.1 clause 6.4.1: "set to the logical erased state"). */
    if (!fill(fs, fs->data_start + body, info.size, WIPED)) {
        return URDOS_FS_ERR_STORAGE;
    }
    memset(raw, 0, sizeof(raw));
    return st_write(fs, object_at(fs, object), raw, sizeof(raw)) ? URDOS_FS_OK : URDOS_FS_ERR_STORAGE;
}

/* ---- a file's own security attributes, and its total file size ---- */

/* Table 9.3: the level 1 key references, PIN Appl 1 to 8. */
#define KEY_REF_APPL_FIRST 0x01u
#define KEY_REF_APPL_LAST 0x08u

/*
 * The application PIN a compact rule's "user authentication" means for a file: the first level 1 key reference the PIN
 * status template of its directory lists, or of the nearest directory above that lists one (clause 9.4.2: the
 * application PIN "belongs to the corresponding application Security Environment"). 0 when none does.
 */
static uint8_t application_pin(const urdos_fs *fs, urdos_node node)
{
    urdos_file_info info;
    uint8_t refs[URDOS_PIN_REFS_MAX];
    unsigned depth;
    size_t count;
    size_t i;

    if (!load_node(fs, node, &info)) {
        return 0u;
    }
    if (!urdos_fs_is_directory(info.kind)) {
        node = info.parent;
    }
    for (depth = 0u; depth <= fs->node_count; depth++) {
        if (!load_node(fs, node, &info) || !urdos_fs_is_directory(info.kind)) {
            return 0u;
        }
        count = urdos_fs_pin_refs(fs, node, refs);
        for (i = 0u; i < count; i++) {
            if (refs[i] >= KEY_REF_APPL_FIRST && refs[i] <= KEY_REF_APPL_LAST) {
                return refs[i];
            }
        }
        if (info.kind == URDOS_FILE_MF) {
            return 0u;
        }
        node = info.parent;
    }
    return 0u;
}

/* ISO/IEC 7816-4 Table 20 as TS 102 221 v18.4 clause 9.2.5's examples use it (pySim's SecCondByte_DO reads it the same). */
#define SC_ALWAYS_BYTE 0x00u
#define SC_NEVER_BYTE 0xFFu
#define SC_USER_AUTHENTICATION 0x10u
#define SC_ALL_CONDITIONS 0x80u

static bool put_rule(uint8_t *rule, size_t cap, size_t *len, const uint8_t *octets, size_t n)
{
    if (n > cap - *len) {
        return false;
    }
    memcpy(&rule[*len], octets, n);
    *len += n;
    return true;
}

/*
 * A compact rule (clause 9.2.5) as the expanded one of clause 9.2.6: per set bit of an AM byte, from b7 down to b1, an
 * AM_DO '80' of that bit with the SC byte that bit has ("a SC byte present for each bit set to '1' in the AM byte except
 * for b8", clause 11.1.1.4.7.1; Example 2 of clause 9.2.5 gives the first to the highest bit). '00' is ALWays, 'FF'
 * NEVer, user authentication without a security environment the application PIN (CRT of Table 9.3); a condition this
 * card does not keep (secure messaging, external authentication, a security environment number) becomes NEVer: what
 * cannot be determined grants nothing (clause 9.2.0). An AM byte with b8 set is proprietary and names no operation.
 */
static bool compact_rule(const urdos_fs *fs, urdos_node node, const uint8_t *value, size_t value_len, uint8_t *rule, size_t cap,
                         size_t *len)
{
    size_t at = 0u;
    uint8_t pin = application_pin(fs, node);

    *len = 0u;
    while (at < value_len) {
        uint8_t am = value[at++];
        uint8_t bit;

        for (bit = 0x40u; bit != 0u; bit = (uint8_t)(bit >> 1)) {
            uint8_t sc;
            uint8_t am_do[3];

            if ((am & bit) == 0u) {
                continue;
            }
            if (at >= value_len) {
                return false; /* fewer SC bytes than bits: no rule */
            }
            sc = value[at++];
            if ((am & 0x80u) != 0u) {
                continue;
            }
            am_do[0] = 0x80u;
            am_do[1] = 0x01u;
            am_do[2] = bit;
            if (!put_rule(rule, cap, len, am_do, sizeof(am_do))) {
                return false;
            }
            if (sc == SC_ALWAYS_BYTE) {
                static const uint8_t always[2] = { 0x90u, 0x00u };

                if (!put_rule(rule, cap, len, always, sizeof(always))) {
                    return false;
                }
            } else if ((sc & (uint8_t)~SC_ALL_CONDITIONS) == SC_USER_AUTHENTICATION && pin != 0u) {
                uint8_t crt[8] = { 0xA4u, 0x06u, 0x83u, 0x01u, 0x00u, 0x95u, 0x01u, 0x08u };

                crt[4] = pin;
                if (!put_rule(rule, cap, len, crt, sizeof(crt))) {
                    return false;
                }
            } else {
                static const uint8_t never[2] = { 0x97u, 0x00u };

                if (!put_rule(rule, cap, len, never, sizeof(never))) {
                    return false;
                }
            }
        }
    }
    return *len > 0u || value_len > 0u;
}

bool urdos_fs_own_rule(const urdos_fs *fs, urdos_node node, uint8_t *rule, size_t cap, size_t *len)
{
    urdos_object_info info;
    uint8_t value[URDOS_OBJECT_SIZE_MAX];
    urdos_object object = urdos_fs_object_find(fs, URDOS_OBJECT_SECURITY, node);

    *len = 0u;
    if (object == URDOS_OBJECT_NONE || !urdos_fs_object_info(fs, object, &info) || !urdos_fs_object_read(fs, object, value, info.size)) {
        return false;
    }
    if (info.variant == URDOS_TAG_SECURITY_EXPANDED) {
        /* Clause 9.2.6: the value of 'AB' is the AM_DO and SC_DO sequence an EF.ARR record holds (clause 9.2.7). */
        if (info.size > cap) {
            return false;
        }
        memcpy(rule, value, info.size);
        *len = info.size;
        return true;
    }
    return compact_rule(fs, node, value, info.size, rule, cap, len);
}

/* The octets a file takes of its own: its node, its body unless it shares another's, its own security attributes. */
static uint32_t own_octets(const urdos_fs *fs, urdos_node node)
{
    uint8_t raw[NODE_SIZE];
    urdos_object_info security;
    urdos_object object;
    uint32_t total = NODE_SIZE;

    if (!st_read(fs, node_at(node), raw, NODE_SIZE) || raw[N_KIND] == URDOS_FILE_NONE) {
        return 0u;
    }
    if ((raw[N_FLAGS] & URDOS_FILE_LINK) == 0u) {
        total += get32(&raw[N_SIZE]);
    }
    object = urdos_fs_object_find(fs, URDOS_OBJECT_SECURITY, node);
    if (object != URDOS_OBJECT_NONE && urdos_fs_object_info(fs, object, &security)) {
        total += OBJECT_SIZE + security.size;
    }
    return total;
}

uint32_t urdos_fs_total_size(const urdos_fs *fs, urdos_node node)
{
    urdos_file_info info;
    urdos_node other;
    uint32_t total = 0u;

    if (!load_node(fs, node, &info)) {
        return 0u;
    }
    if (!urdos_fs_is_directory(info.kind)) {
        return own_octets(fs, node);
    }
    /*
     * "the sum of the total file sizes of all the EFs and DFs contained in this DF plus the amount of available memory in
     * this DF", without "the structural information of the selected DF itself". The memory is the card's (dynamic
     * allocation, TS 102 222 v17.1 clause 6.3.2.2.1): counted once, not once more in every DF below. A DF link shows the
     * files of the DF it names.
     */
    node = urdos_fs_children_of(fs, node);
    for (other = 0u; other < fs->node_count; other++) {
        if (other != node && urdos_fs_in_tree(fs, other, node)) {
            total += own_octets(fs, other);
        }
    }
    return total + urdos_fs_room(fs);
}
