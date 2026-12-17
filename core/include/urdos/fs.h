/* SPDX-License-Identifier: GPL-3.0-or-later OR Apache-2.0
 * -----------------------------------------------------------------------------
 * This file is offered under either of two licences, at your choice,
 * as the SPDX line above says. UrdOS carries the full text of each: the
 * one in its LICENSE file, the other in the LICENSES folder. Each gives
 * its terms in full.
 *
 * It is one of UrdOS's interface headers that the applet runtime VefrRT
 * builds against. UrdOS's NOTICE file lists them under its interface
 * headers notice.
 *
 * The projects:
 * UrdOS: https://github.com/hampushellsberg-dev/UrdOS
 * VefrRT: https://github.com/hampushellsberg-dev/VefrRT
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */

/*
 * UrdOS: the file system of a profile. TS 102 221 v18.4 clause 8.
 *
 * Files live in a storage the port provides. The core reads and writes it only through the
 * two functions of urdos_storage and keeps no file content in its own memory, so the same
 * code runs on a buffer of the workstation port and, later, on the flash store of a board.
 */
#ifndef URDOS_FS_H
#define URDOS_FS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct urdos_tx;

typedef struct urdos_storage {
    void *ctx;
    uint32_t size;
    /* Both return false for a range outside the storage. write is NULL on a read-only storage. */
    bool (*read)(void *ctx, uint32_t at, uint8_t *out, size_t len);
    bool (*write)(void *ctx, uint32_t at, const uint8_t *data, size_t len);
    /*
     * A storage with transactions has these three: what is written between begin and commit
     * is there after a power cut either whole or not at all. A plain buffer leaves them NULL.
     */
    bool (*begin)(void *ctx);
    bool (*commit)(void *ctx);
    void (*abort)(void *ctx);
    /*
     * The transaction what is written here belongs to, when it is not this storage's own: a slice names its owner's
     * (urdos/slice.h), and whoever is handed a file system on it (a command, an installation) begins and commits
     * that one. NULL on a storage that has its own transactions, or none.
     */
    struct urdos_tx *tx;
    /*
     * Whether `octets` more of content can be promised: asked before a body is given room. NULL where the storage is
     * the file system's alone; a slice's pages are shared with others, so its owner counts (urdos/platform.h).
     */
    bool (*room)(void *ctx, uint32_t octets);
} urdos_storage;

/* A file, by its place in the node table. */
typedef uint16_t urdos_node;
#define URDOS_NODE_NONE 0xFFFFu

/* File types and EF structures of clause 8.2. The numbers are on the storage: a new one goes last. */
typedef enum {
    URDOS_FILE_NONE = 0,
    URDOS_FILE_MF,
    URDOS_FILE_DF,
    URDOS_FILE_ADF,
    URDOS_FILE_EF_TRANSPARENT,
    URDOS_FILE_EF_LINEAR_FIXED,
    URDOS_FILE_EF_CYCLIC,
    URDOS_FILE_EF_BER_TLV /* clause 8.2.2.4: data objects, read and written by tag (urdos/bertlv.h) */
} urdos_file_kind;

/* How the short file identifier of an EF is given (clause 11.1.1.4.8). */
typedef enum {
    URDOS_SFI_FROM_FID = 0, /* the five low bits of the file identifier */
    URDOS_SFI_NONE,         /* the file is not reachable by SFI */
    URDOS_SFI_EXPLICIT      /* the value in urdos_file_info.sfi */
} urdos_sfi_mode;

#define URDOS_FID_MF 0x3F00u
/* Clause 8.3: the ADF of the current application. Never the identifier of a stored file. */
#define URDOS_FID_CURRENT_ADF 0x7FFFu
#define URDOS_SFI_MIN 1u
#define URDOS_SFI_MAX 30u
#define URDOS_DF_NAME_MAX 16u
/* Clauses 8.2.2.2 and 8.2.2.3: at most 254 records; 255 bytes in a linear fixed record, 254 in a cyclic one. */
#define URDOS_RECORDS_MAX 254u
#define URDOS_RECORD_LENGTH_MAX 255u
#define URDOS_CYCLIC_RECORD_LENGTH_MAX 254u
/* Key references a DF or ADF may list in its PIN status template. */
#define URDOS_PIN_REFS_MAX 8u
/*
 * The universal PIN (clause 9.4.1): "a global access condition that has been assigned a key reference value '11'". It
 * belongs to no application, so it is created in the context of the MF only. The profile package format carries none
 * (TCA v3.4.1 clause 8.5.1: "Universal PIN is not supported"): an image script or CREATE FILE brings it.
 */
#define URDOS_KEY_REF_UNIVERSAL_PIN 0x11u
/*
 * '8B' with SE IDs (clause 9.2.7, Table 9.0c: File ID, SE ID n1, record X, SE ID n2, record Y): at most one pair per
 * security environment the card has, SE 00 and SE 01 (clause 9.3.1, Table 9.0d).
 */
#define URDOS_ARR_SE_PAIRS_MAX 2u

#define URDOS_FILE_SHAREABLE 0x01u
/* An EF that shares another EF's content, or a DF that is a second name of another DF (TCA v3.4.1 clause 8.3.5). */
#define URDOS_FILE_LINK 0x02u
/* A DF or ADF whose local PINs are another directory's (TCA v3.4.1 clause 8.5.1, pinCodes filePath): `link` names it. */
#define URDOS_FILE_SHARES_PINS 0x04u

/* Life cycle status integer, Table 11.7b. */
#define URDOS_LCS_ACTIVATED 0x05u
#define URDOS_LCS_DEACTIVATED 0x04u
/* Table 11.7b: "0 0 0 0 1 1 - -", the termination state (TS 102 222 v17.1 clauses 6.7 to 6.9). */
#define URDOS_LCS_TERMINATED 0x0Cu
#define URDOS_LCS_IS_TERMINATED(lcs) (((lcs) & 0xFCu) == 0x0Cu)

typedef struct urdos_file_info {
    uint8_t kind;     /* urdos_file_kind */
    uint8_t flags;    /* URDOS_FILE_SHAREABLE, URDOS_FILE_LINK */
    uint16_t fid;     /* 0 for an ADF: it has a name, and '7FFF' while its application is the current one */
    urdos_node parent;
    uint8_t sfi_mode; /* urdos_sfi_mode */
    uint8_t sfi;
    uint8_t lcs;
    uint16_t arr_fid; /* security attributes, referenced format: EF.ARR and record (clause 9.2.7) */
    uint8_t arr_record;
    /* With SE IDs: the pairs as given, arr_record the first pair's record; 0 pairs for the plain form. */
    uint8_t arr_se_count;
    uint8_t arr_se_id[URDOS_ARR_SE_PAIRS_MAX];
    uint8_t arr_se_record[URDOS_ARR_SE_PAIRS_MAX];
    uint8_t special;  /* special file information of TS 102 222 as the profile gave it */
    uint16_t record_length;
    uint8_t record_count;
    uint8_t first_record; /* cyclic EF: the slot that holds record number 1 */
    uint32_t body;        /* place of the content in the storage */
    uint32_t size;        /* EF: the octets of its body; for a transparent EF its file size (clause 11.1.1.4.1) */
    /*
     * An EF link: the EF whose content it shares; a DF link: the DF it is a second name of; a directory with
     * URDOS_FILE_SHARES_PINS: the directory whose local PINs it uses. URDOS_NODE_NONE otherwise.
     */
    urdos_node link;
    /*
     * A BER-TLV EF: its reserved file size and its maximum file size, 0 when it has none
     * (clauses 11.1.1.4.6.6 and 11.1.1.4.6.7). Its body is the maximum when there is one, else the
     * reserved size: the file does not grow beyond it. 0 for every other file.
     */
    uint32_t reserved;
    uint32_t max_size;
} urdos_file_info;

/* What a file is created from. */
typedef struct urdos_file_spec {
    uint8_t kind;
    bool shareable;
    uint16_t fid;
    urdos_node parent;
    uint8_t sfi_mode;
    uint8_t sfi;
    uint8_t lcs;
    uint16_t arr_fid;
    uint8_t arr_record;
    uint8_t arr_se_count; /* '8B' with SE IDs, as urdos_file_info has it; arr_record is then the first pair's record */
    uint8_t arr_se_id[URDOS_ARR_SE_PAIRS_MAX];
    uint8_t arr_se_record[URDOS_ARR_SE_PAIRS_MAX];
    uint8_t special;
    uint16_t record_length; /* linear fixed and cyclic */
    uint8_t record_count;
    uint32_t size;          /* transparent; a BER-TLV EF: its reserved file size (TS 102 222 v17.1 clause 6.3) */
    uint32_t max_size;      /* a BER-TLV EF: its maximum file size, 0 for none */
    const uint8_t *df_name; /* ADF */
    uint8_t df_name_len;
    const uint8_t *pin_refs; /* MF, DF, ADF: the key references of its PIN status template */
    uint8_t pin_ref_count;
    urdos_node link;        /* an EF to share the content of, a DF to be a second name of (a DF link), or URDOS_NODE_NONE */
} urdos_file_spec;

typedef enum {
    URDOS_FS_OK = 0,
    URDOS_FS_ERR_STORAGE,      /* the storage refused a read or a write */
    URDOS_FS_ERR_FORMAT,       /* not a file system of this version */
    URDOS_FS_ERR_FULL,         /* no node or no room left */
    URDOS_FS_ERR_PARAMETER,    /* a value outside what clause 8 allows */
    URDOS_FS_ERR_PARENT,       /* the parent is not a directory, or the MF is missing or doubled */
    URDOS_FS_ERR_DUPLICATE_FID, /* clause 8.3: no two files under one parent with the same identifier; nor a PIN or an object twice */
    URDOS_FS_ERR_DUPLICATE_SFI, /* clause 8.3: nor with the same SFI */
    URDOS_FS_ERR_DUPLICATE_NAME, /* clause 8.3: a DF name is unique within the card */
    URDOS_FS_ERR_LINK          /* the link target is not an EF */
} urdos_fs_error;

typedef struct urdos_fs {
    const urdos_storage *storage;
    uint16_t node_capacity;
    uint16_t node_count;
    uint16_t pin_capacity;
    uint16_t pin_count;
    uint16_t object_capacity;
    uint16_t object_count;
    uint32_t pin_start;
    uint32_t object_start;
    uint32_t data_start;
    uint32_t data_used;
    bool mounted;
} urdos_fs;

/* Write an empty file system for node_capacity files, pin_capacity PINs and PUKs and object_capacity objects into the storage. */
urdos_fs_error urdos_fs_format(urdos_fs *fs, const urdos_storage *storage, uint16_t node_capacity, uint16_t pin_capacity,
                               uint16_t object_capacity);
/* Take a storage that holds a file system. */
urdos_fs_error urdos_fs_mount(urdos_fs *fs, const urdos_storage *storage);
/*
 * Every live body moved down to the start of the content region, and what is left behind wiped: the room a deletion
 * left as a gap is at the end afterwards, where the owner of a slice can give its pages back. The file system does
 * this by itself when a new body does not fit.
 */
urdos_fs_error urdos_fs_compact(urdos_fs *fs);
/*
 * The file system has no transaction of its own: the storage's one transaction belongs to its owner (urdos/tx.h), and
 * what the file system writes goes into it. After an abort, and after a commit that failed, the owner mounts the file
 * system again: what it had in RAM is ahead of the storage.
 */
/* Bytes of the storage in use: header, tables and content. */
uint32_t urdos_fs_used(const urdos_fs *fs);

urdos_fs_error urdos_fs_create(urdos_fs *fs, const urdos_file_spec *spec, urdos_node *created);
/*
 * TS 102 221 v18.4 clause 8.3 whole for a new file's identifier under `parent` (a DF link: the DF it names): true when
 * it is a sibling's, the parent's, the grandparent's, a child's of the grandparent or a child's of a DF beside the new
 * file, so that "the immediate children of the current DF, the parent DF or the immediate children of the parent DF"
 * would not all differ for some current DF. urdos_fs_create holds only the first (no two under one parent); the
 * creations a terminal or a profile package asks for hold all (core/src/cmd_admin.c, core/src/pkg_files.c).
 */
bool urdos_fs_fid_collides(const urdos_fs *fs, urdos_node parent, uint16_t fid);

/*
 * Deletion and resizing (TS 102 222 v17.1 clauses 6.4 and 6.10). A freed node has kind
 * URDOS_FILE_NONE and is taken again by the next creation, the lowest index first; content is
 * taken from the end of the region and a region that has no room left is compacted (bodies moved
 * down in the order of their offsets, every offset rewritten) before the allocation is refused.
 * Each call is one transaction's worth of writes: a power cut leaves what the transaction around
 * it leaves. A freed body is wiped at once, and so is what a compaction leaves behind it.
 *
 * Is `node` in the tree under `root` (root included)?
 */
bool urdos_fs_in_tree(const urdos_fs *fs, urdos_node node, urdos_node root);
/* Is `node` a slot below the node count that a deletion freed? A reader of the table skips it; any other node that
 * does not load is damage. */
bool urdos_fs_slot_free(const urdos_fs *fs, urdos_node node);
/*
 * Does a link from outside the tree under `root` name a file inside it (TCA v3.4.1 clause 8.3.5), or a directory outside
 * it use the local PINs of one inside it (clause 8.5.1)?
 */
bool urdos_fs_linked_into(const urdos_fs *fs, urdos_node root);
/*
 * The directory whose children a directory shows: a DF link's target, else the directory itself; URDOS_NODE_NONE for
 * no directory. Every lookup of a child (urdos_fs_child, urdos_fs_child_by_sfi) goes through it.
 */
urdos_node urdos_fs_children_of(const urdos_fs *fs, urdos_node directory);
/*
 * `directory` (a DF or ADF that has no local PIN of its own) uses the local PINs of `source` from now on: a PIN of a
 * local key reference is looked for in `source` before the directories above (TCA v3.4.1 clause 8.5.1: "PIN can be
 * either defined in the current context or shared with another DF/ADF"). Once.
 */
urdos_fs_error urdos_fs_share_pins(urdos_fs *fs, urdos_node directory, urdos_node source);
/* Is a file, or a directory above it, in the termination state (TS 102 222 v17.1 clauses 6.7.1 and 6.8.1)? */
bool urdos_fs_terminated(const urdos_fs *fs, urdos_node node);
/* Is a directory strictly above `node` in the termination state ("any files in the subtree ... no longer accessible")? */
bool urdos_fs_terminated_above(const urdos_fs *fs, urdos_node node);
/*
 * Delete `root` and its tree: every node, its body (a link's content stays with the file it names), the PINs whose
 * context is in the tree, the objects whose owner is, and the last application when it is in the tree. Not the MF,
 * and not a tree another link names (URDOS_FS_ERR_LINK). What else holds a node of the tree is the caller's to clear
 * first (selections, the verification states of its PINs, the AKA mappings of other applications).
 */
urdos_fs_error urdos_fs_delete(urdos_fs *fs, urdos_node root);
/*
 * The body of a transparent EF to `size` octets, or of a linear fixed EF to `size` / its record length records (at
 * least one, at most URDOS_RECORDS_MAX). The octets kept are unchanged, new ones are 'FF', removed ones wiped. A link
 * resizes the content it shares. URDOS_FS_ERR_FULL when the region cannot hold it even compacted.
 */
urdos_fs_error urdos_fs_resize(urdos_fs *fs, urdos_node ef, uint32_t size);
/*
 * A BER-TLV EF's body to `body` octets ('FF' when it grows), and its reserved size and whether it has a maximum (then
 * the body is the maximum). What the objects take has to lie inside the new body: the caller has swept or cleared it.
 */
urdos_fs_error urdos_fs_resize_ber(urdos_fs *fs, urdos_node ef, uint32_t body, uint32_t reserved, bool has_maximum);
/* The octets of content a creation could still take, after a compaction. */
uint32_t urdos_fs_room(const urdos_fs *fs);
/*
 * Total file size (TS 102 221 v18.4 clause 11.1.1.4.2) on a card of dynamic allocation: for an EF its body and its
 * structural information (its node, and its own security attributes when it has them); for a directory the same of
 * every file below it (not its own), plus urdos_fs_room once. 0 for no file.
 */
uint32_t urdos_fs_total_size(const urdos_fs *fs, urdos_node node);

/* The MF, or URDOS_NODE_NONE while there is none. */
urdos_node urdos_fs_mf(const urdos_fs *fs);
/*
 * The application that was active last, URDOS_NODE_NONE when none was. It is on the storage,
 * because selection by partial DF name finds it "even if it was during a previous card session"
 * (TS 102 221 v18.4 clause 8.5.1.2). Setting the value it has writes nothing.
 */
urdos_node urdos_fs_last_application(const urdos_fs *fs);
/*
 * The applications active last, most recent first, each once (TS 31.102 v19.5 clause 5.1.1.1: "the last selected USIM
 * application", TS 102 221 v18.4 clause 8.5.1.2: "the last active application matching the partial DF name"): their
 * count, at most URDOS_LAST_APPLICATIONS; the oldest leaves the list when a fifth is selected.
 */
#define URDOS_LAST_APPLICATIONS 4u
size_t urdos_fs_last_applications(const urdos_fs *fs, urdos_node out[URDOS_LAST_APPLICATIONS]);
bool urdos_fs_set_last_application(urdos_fs *fs, urdos_node adf);
bool urdos_fs_info(const urdos_fs *fs, urdos_node node, urdos_file_info *info);
bool urdos_fs_is_directory(uint8_t kind);
bool urdos_fs_is_ef(uint8_t kind);

/* A file directly under a directory, by identifier or by SFI. ADFs are never found by identifier. */
urdos_node urdos_fs_child(const urdos_fs *fs, urdos_node directory, uint16_t fid);
urdos_node urdos_fs_child_by_sfi(const urdos_fs *fs, urdos_node directory, uint8_t sfi);
/* The SFI of an EF, or 0 when it has none. */
uint8_t urdos_fs_sfi(const urdos_file_info *info);
/* The file that holds the content `node` shows: its link target, or itself. URDOS_NODE_NONE for no file. */
urdos_node urdos_fs_content_owner(const urdos_fs *fs, urdos_node node);

/*
 * ADFs in the order they were created. urdos_fs_next_adf returns the ADF after `after`
 * (URDOS_NODE_NONE: the first), urdos_fs_previous_adf the one before `before`
 * (URDOS_NODE_NONE: the last); both return URDOS_NODE_NONE at the end.
 */
urdos_node urdos_fs_next_adf(const urdos_fs *fs, urdos_node after);
urdos_node urdos_fs_previous_adf(const urdos_fs *fs, urdos_node before);
/* The DF name of an ADF: its length, 0 for any other file. out holds URDOS_DF_NAME_MAX bytes. */
size_t urdos_fs_df_name(const urdos_fs *fs, urdos_node node, uint8_t *out);
/* The key references of a directory's PIN status template. out holds URDOS_PIN_REFS_MAX bytes. */
size_t urdos_fs_pin_refs(const urdos_fs *fs, urdos_node node, uint8_t *out);

/* Content of an EF. Both refuse a range outside the file. A link reads and writes its target. */
bool urdos_fs_read(const urdos_fs *fs, urdos_node ef, uint32_t offset, uint8_t *out, size_t len);
bool urdos_fs_write(urdos_fs *fs, urdos_node ef, uint32_t offset, const uint8_t *data, size_t len);
/* One record, by its number from 1 (clauses 8.2.2.2 and 8.2.2.3). out holds the record length. */
bool urdos_fs_read_record(const urdos_fs *fs, urdos_node ef, uint8_t number, uint8_t *out);
bool urdos_fs_write_record(urdos_fs *fs, urdos_node ef, uint8_t number, const uint8_t *data);
/* Set the life cycle status byte of a file (Table 11.7b): activation and deactivation of an EF. */
bool urdos_fs_set_lcs(urdos_fs *fs, urdos_node node, uint8_t lcs);
/*
 * A cyclic EF takes new data in its oldest record, which then is record number 1
 * (clause 8.2.2.3). The data is written first and the numbering turned after it.
 */
bool urdos_fs_cyclic_write(urdos_fs *fs, urdos_node ef, const uint8_t *data);

/*
 * PINs and their unblocking codes. Each belongs to the directory it was created in: the MF for
 * a global key reference, an ADF or DF for a local one (clauses 9.4.2 and 9.4.3).
 */
typedef uint16_t urdos_pin;
#define URDOS_PIN_NONE 0xFFFFu
#define URDOS_PIN_VALUE_SIZE 8u
/* PINs and PUKs a card can hold: the verification state of each is one bit in the card's memory. */
#define URDOS_PIN_SLOTS 64u

typedef enum {
    URDOS_SECRET_PIN = 1,
    URDOS_SECRET_PUK
} urdos_secret_kind;

#define URDOS_PIN_ENABLED 0x01u
#define URDOS_PIN_CHANGE_ALLOWED 0x02u
#define URDOS_PIN_STATE_CHANGE_ALLOWED 0x04u

typedef struct urdos_pin_info {
    uint8_t kind;        /* urdos_secret_kind */
    uint8_t key_ref;     /* Table 9.3 */
    urdos_node context;
    uint8_t flags;       /* URDOS_PIN_* ; a PUK has none */
    uint8_t tries_max;
    uint8_t tries_left;
    uint8_t unblock_ref; /* a PIN: the key reference of its PUK, 0 when it has none */
    uint8_t value[URDOS_PIN_VALUE_SIZE];
} urdos_pin_info;

urdos_fs_error urdos_fs_pin_create(urdos_fs *fs, const urdos_pin_info *pin);
bool urdos_fs_pin_info(const urdos_fs *fs, urdos_pin pin, urdos_pin_info *info);
/* Store what may change of a PIN or PUK: its value, its flags and the attempts left. */
bool urdos_fs_pin_update(urdos_fs *fs, urdos_pin pin, const urdos_pin_info *info);
/*
 * The PIN or PUK a key reference means in a directory: the one created there, else in the
 * nearest directory above it. URDOS_PIN_NONE when there is none.
 */
urdos_pin urdos_fs_pin_find(const urdos_fs *fs, uint8_t kind, uint8_t key_ref, urdos_node directory);

/*
 * Objects that are no files: what the card holds for an application and never shows on the
 * interface, such as the key of its authentication algorithm. One object of a kind per owner.
 */
typedef uint16_t urdos_object;
#define URDOS_OBJECT_NONE 0xFFFFu
#define URDOS_OBJECT_SIZE_MAX 255u
/* Objects an image can hold: the bound of the walk over the table. */
#define URDOS_OBJECT_SLOTS 64u

typedef enum {
    URDOS_OBJECT_AKA = 1,       /* the authentication parameters of a network access application (urdos/aka.h) */
    URDOS_OBJECT_SQN = 2,       /* the sequence numbers that application accepted (urdos/sqn.h) */
    URDOS_OBJECT_AUTH_COUNT = 3, /* the profile's count of AUTHENTICATE commands and its limit; its owner is the MF */
    URDOS_OBJECT_SEED = 4,       /* the card's seed for its random numbers (urdos/random.h); its owner is the MF */
    /*
     * A profile's security domains, their key sets and its RFM instances (urdos/sd.h), owned by its MF; several of a
     * kind, told apart by `variant`: the domain's index, the index and the key version, the instance's index.
     */
    URDOS_OBJECT_SD = 5,
    URDOS_OBJECT_KEYSET = 6,
    URDOS_OBJECT_RFM = 7,
    /* An eUICC's own private key (urdos/platform.h), owned by the MF of the platform's file system; `variant` is its curve. */
    URDOS_OBJECT_EUICC_KEY = 8,
    /* A security domain's SCP03 key set (urdos/sd.h): key versions '30' to '3F' (CIC v2.1 Table 4-1), apart from SCP80's. */
    URDOS_OBJECT_KEYSET_SCP03 = 9,
    /* A security domain's Data Store (urdos/sd.h): the data objects personalisation wrote to it; `variant` is its index. */
    URDOS_OBJECT_SD_STORE = 10,
    /* A domain's install parameters (urdos/sd_install.h), on the MF; `variant` is its index. */
    URDOS_OBJECT_SD_INSTALL = 11,
    /*
     * A file's own security attributes (TS 102 221 v18.4 clause 11.1.1.4.7), as CREATE FILE gave them: `variant` is the
     * tag, '8C' compact or 'AB' expanded, the content its value. Its owner is the file; a file without one has '8B'.
     */
    URDOS_OBJECT_SECURITY = 12,
    /* The test configuration state of the profile (TS 102 221 v18.4 Annex N), owned by its MF; one octet, Table 11.7a1. */
    URDOS_OBJECT_TEST_CONFIG = 13,
    /*
     * A part of a security domain's key that is no key set's
     * (urdos/sd.h, the key records), on the MF; `variant` is any free
     * number, the domain, version and identifier are in its content.
     */
    URDOS_OBJECT_SD_KEY = 14,
    /*
     * An SSIM's EAP-AKA' parameters (urdos/ssim.h), owned
     * by its ADF.
     */
    URDOS_OBJECT_SSIM_EAP = 15,
    /*
     * The fast re-authentication state of a DF EAP's client (TS 102 310 v9.1 with
     * EAP-AKA or EAP-AKA', urdos/eap.h), owned by the application's ADF; one per ADF.
     */
    URDOS_OBJECT_EAP_REAUTH = 16,
    /*
     * A pre-shared key of TS 102 484 v11.2 clause 5.1.4 (urdos/sc484.h), `variant`
     * its index, and the Master SAs made from them ("Master SA's shall exist until
     * they expire or until they are terminated", clause 5.1.3.2), on the MF.
     */
    URDOS_OBJECT_SC484_KEY = 17,
    URDOS_OBJECT_SC484_MASTER = 18,
    /*
     * What a network access application keeps of GBA_U, Ks and
     * the Ks_int_NAF keys (urdos/gba.h), owned by its ADF.
     */
    URDOS_OBJECT_GBA = 19,
    /*
     * A Ks_local of Local Key Establishment (urdos/lke.h),
     * owned by the ADF; `variant` is its slot.
     */
    URDOS_OBJECT_LKE = 20,
    /*
     * A domain's counters of the secured packets, one per TAR and key version (urdos/ota_counter.h),
     * on the MF of the file system that holds the domain; `variant` its index.
     */
    URDOS_OBJECT_OTA_COUNTERS = 21,
    /*
     * GP SEAC v1.1.0.10, urdos/ara.h: an access rule application of the profile (the ARA-M or an ARA-C), its `variant`
     * its index; and the pages of its rules, `variant` its index * URDOS_ARA_PAGES_MAX + the page. On the MF.
     */
    URDOS_OBJECT_ARA = 22,
    URDOS_OBJECT_ARA_RULES = 23,
    /*
     * GP Amendment I v1.2, urdos/sems.h: on the platform's MF: the SEMS Application and its credentials,
     * the certificates of the CASD keys it returns (`variant` the criterion of Table 7-36 and the part),
     * the owner of what a script created (`variant` its slot), the script execution status of clause 4.14.
     */
    URDOS_OBJECT_SEMS = 26,
    URDOS_OBJECT_SEMS_CERT = 27,
    URDOS_OBJECT_SEMS_OWNER = 28,
    URDOS_OBJECT_SEMS_STATUS = 29,
    /* The PERSO block's Current Personalized Application AID (GP Amendment I v1.2 clause 4.10). */
    URDOS_OBJECT_SEMS_PERSO = 34,
    /*
     * MBMS, urdos/mbms.h: owned by the USIM's ADF: the MUKs of a record of EF MUK, the last generated and the last successfully
     * used (`variant` the record's number); an MSK with its MIKEY-RAND and key validity (`variant` its slot).
     */
    URDOS_OBJECT_MBMS_MUK = 39,
    URDOS_OBJECT_MBMS_MSK = 40
} urdos_object_kind;

/* The tags of a file's own security attributes (TS 102 221 v18.4 clauses 11.1.1.4.7.1 and 11.1.1.4.7.2). */
#define URDOS_TAG_SECURITY_COMPACT 0x8Cu
#define URDOS_TAG_SECURITY_EXPANDED 0xABu

typedef struct urdos_object_info {
    uint8_t kind;     /* urdos_object_kind */
    uint8_t variant;  /* what the content is, by the kind's own table */
    uint8_t options;
    urdos_node owner; /* the ADF it belongs to */
    uint16_t size;
} urdos_object_info;

urdos_fs_error urdos_fs_object_create(urdos_fs *fs, const urdos_object_info *info, const uint8_t *data);
urdos_object urdos_fs_object_find(const urdos_fs *fs, uint8_t kind, urdos_node owner);
/* The object of a kind, owner and variant: the kinds that hold several per owner (URDOS_OBJECT_SD and after). */
urdos_object urdos_fs_object_find_variant(const urdos_fs *fs, uint8_t kind, urdos_node owner, uint8_t variant);
bool urdos_fs_object_info(const urdos_fs *fs, urdos_object object, urdos_object_info *info);
/* The first len bytes of an object; false when it has fewer. */
bool urdos_fs_object_read(const urdos_fs *fs, urdos_object object, uint8_t *out, uint16_t len);
/* `len` bytes of an object from an offset on; false when it does not reach that far. */
bool urdos_fs_object_read_at(const urdos_fs *fs, urdos_object object, uint16_t offset, uint8_t *out, uint16_t len);
/* Bytes of an object from an offset on; false when it does not reach that far. Its size never changes. */
bool urdos_fs_object_write(urdos_fs *fs, urdos_object object, uint16_t offset, const uint8_t *data, uint16_t len);
/* An object removed: its content wiped where it lies and its entry freed (the room it took comes back at a compaction). */
urdos_fs_error urdos_fs_object_delete(urdos_fs *fs, urdos_object object);
/*
 * A file's own access rule in the expanded form of clause 9.2.6, for urdos/access.h to evaluate in place of an EF.ARR
 * record: an expanded attribute as it is, a compact one (clause 9.2.5) rewritten one AM_DO per bit of its AM byte.
 * False when the file has no attributes of its own ('8B': its rule is in an EF.ARR) or they do not fit `cap`.
 */
bool urdos_fs_own_rule(const urdos_fs *fs, urdos_node node, uint8_t *rule, size_t cap, size_t *len);
#define URDOS_OWN_RULE_MAX 255u

#endif
