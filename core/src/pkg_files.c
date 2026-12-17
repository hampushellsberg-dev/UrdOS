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
 * UrdOS: the elements of a profile package that make files (TCA eUICC Profile Package v3.4.1,
 * "the format"): the elements carried by a template of Annex A (clause 8.3.4) and generic file
 * management (clause 8.3.5).
 *
 * A template element names its template and then has one "File" per file of it. A "File" is
 * processed as Figure 2 of clause 8.3.2 draws it; what a profile may change of a template file
 * is the table of clause 8.3.3, and what it has to give for a file of its own the table of
 * clause 8.3.5. The templates are tables generated from the document (saip_templates.inc).
 *
 * A file is filled when it is made: with the pattern the profile gives, else with the template's
 * default value, else with 'FF' (ETSI TS 102 222 v17.1 clause 6.3.2.2.2 has the two kinds of
 * pattern). Content from the package is written over that as it arrives.
 */
#include "internal.h"
#include "pkg.h"

#include <string.h>

/* ---- the templates as tables ---- */

enum { TEMPLATE_MF = 1, TEMPLATE_DF, TEMPLATE_ADF, TEMPLATE_TRANSPARENT, TEMPLATE_LINEAR_FIXED, TEMPLATE_CYCLIC, TEMPLATE_BER_TLV };
/* "Content Required": the profile is expected to bring the content; the default is 'FF' as for any file without a default value. */
#define TEMPLATE_CONTENT_REQUIRED 0x01u
#define TEMPLATE_HIGH_UPDATE 0x02u
/* 'X' in the table: the profile gives the number of records, or the size. */
#define TEMPLATE_RECORDS_GIVEN 0x04u
#define TEMPLATE_SIZE_GIVEN 0x08u
/* The member that carries the file is OPTIONAL in the module. */
#define TEMPLATE_MEMBER_OPTIONAL 0x10u
/* A file whose directory is not of the template: it goes where the template is put. */
#define TEMPLATE_PLACE 0xFFu
/* TEMPLATE_VALUE_NOTE: "Non-pattern content as per Note N" (Annex A clause 9.10.1, page 105); the note's number is in `value`. */
enum { TEMPLATE_VALUE_NONE = 0, TEMPLATE_VALUE_FILL, TEMPLATE_VALUE_REPEAT, TEMPLATE_VALUE_PLATFORM, TEMPLATE_VALUE_NO_TLV, TEMPLATE_VALUE_NOTE };
enum { TEMPLATE_IN_ROOT = 0, TEMPLATE_IN_MF, TEMPLATE_IN_APPLICATION };

typedef struct {
    uint8_t member; /* the tag number of its "File" in the element */
    uint8_t kind;
    uint8_t flags;
    uint8_t parent; /* the row of its directory, counted from the template's first, or TEMPLATE_PLACE */
    uint16_t fid;   /* 0: an application, which has none of its own */
    uint16_t size;  /* of the file (transparent, BER-TLV) or of a record */
    uint8_t records;
    uint8_t arr; /* the record of EF.ARR */
    uint8_t sfi; /* 0: none */
    uint8_t value_kind;
    uint16_t value; /* where in TEMPLATE_VALUES its default value begins */
    uint8_t value_len;
} template_file;

typedef struct {
    uint8_t element; /* the element that carries it */
    uint8_t arc;     /* 2.23.143.1.2.<arc>[.<version>] */
    uint8_t version;
    bool by_default; /* a "Created by default" template (clause 8.3.1) */
    uint8_t place;
    uint16_t first;
    uint16_t count;
} template_info;

#include "saip_templates.inc"

#define TEMPLATE_COUNT (sizeof(TEMPLATES) / sizeof(TEMPLATES[0]))

/* The identifiers of the templates: 2.23.143.1.2.<arc>[.<version>] (Annex B), as the contents octets of an OBJECT IDENTIFIER. */
static const uint8_t TEMPLATE_ARCS[] = { 0x67u, 0x81u, 0x0Fu, 0x01u, 0x02u };

/* ---- names from the generated tables ---- */

/* The members of Fcp and of ProprietaryInfo by their place in the module, which is the order DER has them in. */
enum {
#define X(NAME, FORM, NUMBER, OPTIONAL) FCP_##NAME,
    URDOS_SAIP_FCP_TABLE(X)
#undef X
    FCP_MEMBERS
};
enum {
#define X(NAME, FORM, NUMBER, OPTIONAL) PROPRIETARY_##NAME,
    URDOS_SAIP_PROPRIETARY_TABLE(X)
#undef X
    PROPRIETARY_MEMBERS
};
enum {
#define X(NAME, FORM, NUMBER) FILE_##NAME##_TAG = (int)(((uint32_t)(FORM) << 24) | (NUMBER)),
    URDOS_SAIP_FILE_TABLE(X)
#undef X
    FILE_TAGS_END = 0
};
enum {
#define X(NAME, FORM, NUMBER) MANAGEMENT_##NAME##_TAG = (int)(((uint32_t)(FORM) << 24) | (NUMBER)),
    URDOS_SAIP_FILE_MANAGEMENT_TABLE(X)
#undef X
    MANAGEMENT_TAGS_END = 0
};

static int fcp_member(urdos_der_tag tag)
{
    int index = 0;

#define X(NAME, FORM, NUMBER, OPTIONAL)                      \
    if (tag == URDOS_DER_TAG(FORM, NUMBER)) {                \
        return index;                                        \
    }                                                        \
    index++;
    URDOS_SAIP_FCP_TABLE(X)
#undef X
    return -1;
}

static int proprietary_member(urdos_der_tag tag)
{
    int index = 0;

#define X(NAME, FORM, NUMBER, OPTIONAL)                      \
    if (tag == URDOS_DER_TAG(FORM, NUMBER)) {                \
        return index;                                        \
    }                                                        \
    index++;
    URDOS_SAIP_PROPRIETARY_TABLE(X)
#undef X
    return -1;
}

#define HAS(fcp, member) ((((fcp)->seen >> (member)) & 1u) != 0u)

/* Where a "File" stands (Figure 2 of clause 8.3.2). */
enum { STAGE_START = 0, STAGE_MADE, STAGE_NOT_TO_BE_MADE };

/* File descriptor byte (ETSI TS 102 221 v18.4 clause 11.1.1.4.3, Table 11.5). */
#define DESCRIPTOR_SHAREABLE 0x40u
#define DESCRIPTOR_TYPE_MASK 0x38u
#define DESCRIPTOR_DIRECTORY 0x38u
#define DESCRIPTOR_STRUCTURE_MASK 0x07u
#define DESCRIPTOR_TRANSPARENT 0x01u
#define DESCRIPTOR_LINEAR_FIXED 0x02u
#define DESCRIPTOR_CYCLIC 0x06u
#define DESCRIPTOR_BER_TLV 0x39u

/* EF ENV-CLASSES, which a package never makes (SGP.22 v2.7 clause 3.4.3). */
#define FID_ENV_CLASSES 0x2F07u

/* The EF.ARR a record number alone means (clause 8.3.2, securityAttributesReferenced). */
#define ARR_AT_MF 0x2F06u
#define ARR_ELSEWHERE 0x6F06u

/* Special file information (TS 102 222 v17.1 Table 5). */
#define SPECIAL_HIGH_UPDATE 0x80u

/* What is not made by decision of the format, with a status that may let the installation go on. */
typedef enum { MADE = 0, NOT_MADE, ENDED } outcome;

static urdos_install_files *files_of(urdos_install *install)
{
    return &install->files;
}

bool urdos_pkg_template_element(uint8_t element)
{
    for (size_t i = 0; i < TEMPLATE_COUNT; i++) {
        if (TEMPLATES[i].element == element) {
            return true;
        }
    }
    return false;
}

void urdos_pkg_files_begin(urdos_install *install)
{
    urdos_install_files *files = files_of(install);

    memset(files, 0, sizeof(*files));
    files->iot_usim = URDOS_NODE_NONE;
    files->application = URDOS_NODE_NONE;
    files->pin_context = URDOS_NODE_NONE;
    files->first_directory = URDOS_NODE_NONE;
    files->directory = URDOS_NODE_NONE;
    files->file = URDOS_NODE_NONE;
}

void urdos_pkg_files_element(urdos_install *install)
{
    urdos_install_files *files = files_of(install);

    files->first_directory = URDOS_NODE_NONE;
    files->made_mf = false;
    files->template_known = false;
    files->os_files_answered = false;
    files->directory_count = 0;
    files->stage = STAGE_START;
    files->in_fcp = false;
    files->in_proprietary = false;
    files->lost = false;
    /* Generic file management starts at the MF with no file selected (clause 8.3.5). */
    files->directory = urdos_fs_mf(install->fs);
    files->file = URDOS_NODE_NONE;
    files->pointer = 0;
    install->any_member = false;
}

/* ---- a file is made ---- */

static urdos_der_verdict storage_trouble(urdos_install *install, urdos_fs_error error)
{
    switch (error) {
    case URDOS_FS_ERR_FULL:
        return urdos_pkg_give_up(install, URDOS_PE_NOT_ENOUGH_MEMORY);
    case URDOS_FS_ERR_STORAGE:
    case URDOS_FS_ERR_FORMAT:
        return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
    default:
        /* A file that is there already, a size or a reference the card cannot have: values the profile gave. */
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
}

/* A file the card does not make, for a feature it lacks: the element goes on without it unless it is mandated. */
static outcome lacking_feature(urdos_install *install)
{
    urdos_install_files *files = files_of(install);

    if (install->mandated) {
        (void)urdos_pkg_give_up(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
        return ENDED;
    }
    urdos_pkg_warn(install, URDOS_PE_FEATURE_NOT_SUPPORTED);
    files->lost = true;
    files->file = URDOS_NODE_NONE;
    files->stage = STAGE_MADE;
    return NOT_MADE;
}

static bool fill(urdos_install *install, urdos_node node, uint32_t size, uint32_t unit, uint8_t kind, const uint8_t *pattern, uint8_t len)
{
    uint8_t block[64];
    uint32_t at = 0;

    while (at < size) {
        uint32_t n = (size - at < sizeof(block)) ? size - at : (uint32_t)sizeof(block);

        for (uint32_t i = 0; i < n; i++) {
            uint32_t position = (at + i) % unit;

            if (kind == TEMPLATE_VALUE_FILL) {
                /* The pattern, then its last octet to the end. */
                block[i] = pattern[(position < len) ? position : (uint32_t)(len - 1u)];
            } else if (kind == TEMPLATE_VALUE_REPEAT) {
                block[i] = pattern[position % len];
            } else {
                block[i] = 0xFFu;
            }
        }
        if (!urdos_fs_write(install->fs, node, at, block, n)) {
            return false;
        }
        at += n;
    }
    return true;
}

/* A path of file identifiers from the MF; an application is named by the identifier the profile gave it. */
static urdos_node resolve(urdos_install *install, const uint8_t *path, uint8_t len);

urdos_node urdos_pkg_resolve(urdos_install *install, const uint8_t *path, uint8_t len)
{
    return resolve(install, path, len);
}

static urdos_node resolve(urdos_install *install, const uint8_t *path, uint8_t len)
{
    urdos_install_files *files = files_of(install);
    urdos_node node = urdos_fs_mf(install->fs);

    if ((len & 1u) != 0u || len > URDOS_INSTALL_PATH_MAX) {
        return URDOS_NODE_NONE;
    }
    for (uint8_t at = 0; at < len && node != URDOS_NODE_NONE; at = (uint8_t)(at + 2u)) {
        uint16_t fid = (uint16_t)(((uint16_t)path[at] << 8) | path[at + 1u]);
        urdos_node next = URDOS_NODE_NONE;

        if (at == 0u) {
            for (uint8_t i = 0; i < files->application_count; i++) {
                if (files->applications[i].fid == fid) {
                    next = files->applications[i].node;
                }
            }
        }
        node = (next != URDOS_NODE_NONE) ? next : urdos_fs_child(install->fs, node, fid);
    }
    return node;
}

/* What a file is made from, once template and profile are merged. */
typedef struct {
    uint8_t kind; /* TEMPLATE_* */
    urdos_node parent;
    uint16_t fid;
    bool shareable;
    uint8_t lcs;
    uint16_t arr_fid;
    uint8_t arr_record;
    uint8_t sfi_mode;
    uint8_t sfi;
    uint8_t special;
    uint16_t record_length;
    uint32_t size; /* of the whole content */
    uint8_t value_kind;
    const uint8_t *value;
    uint8_t value_len;
    uint32_t max_size; /* a BER-TLV file: its maximum file size, 0 for none */
} plan;

/* The parts of a profile's Fcp that mean the same for a template file and for a file of the profile's own. */
static bool plan_common(urdos_install *install, const urdos_install_fcp *fcp, plan *p)
{
    bool under_mf = p->parent == urdos_fs_mf(install->fs);

    if (fcp != NULL && HAS(fcp, FCP_LCSI)) {
        p->lcs = fcp->lcs;
    }
    if (fcp != NULL && HAS(fcp, FCP_SECURITY_ATTRIBUTES_REFERENCED)) {
        /* EF.ARR and record, or the record alone with the EF.ARR "implicitly known from the context". */
        if (fcp->arr_len == 3u) {
            p->arr_fid = (uint16_t)(((uint16_t)fcp->arr[0] << 8) | fcp->arr[1]);
            p->arr_record = fcp->arr[2];
        } else if (fcp->arr_len == 1u) {
            p->arr_record = fcp->arr[0];
        } else {
            return false;
        }
    }
    if (p->arr_fid == 0u) {
        p->arr_fid = (p->kind == TEMPLATE_MF || p->kind == TEMPLATE_ADF || under_mf) ? ARR_AT_MF : ARR_ELSEWHERE;
    }
    return p->arr_record != 0u;
}

/* shortEFID (clause 8.3.2): no octet is "no SFI"; one octet has the SFI in bits 8 to 4 and zeros below. */
static bool plan_sfi(const urdos_install_fcp *fcp, plan *p)
{
    if (fcp->sfi_len == 0u) {
        p->sfi_mode = URDOS_SFI_NONE;
        return true;
    }
    if ((fcp->sfi & 0x07u) != 0u || (fcp->sfi >> 3) < URDOS_SFI_MIN || (fcp->sfi >> 3) > URDOS_SFI_MAX) {
        return false;
    }
    p->sfi_mode = URDOS_SFI_EXPLICIT;
    p->sfi = (uint8_t)(fcp->sfi >> 3);
    return true;
}

/* The pattern and the special file information a profile gives for an EF (ProprietaryInfo). */
static void plan_proprietary(const urdos_install_fcp *fcp, plan *p)
{
    /* The member has a default in the module: left out, it is '00', whatever the template says. */
    p->special = fcp->special;
    if (fcp->pattern_len != 0u) {
        p->value_kind = ((fcp->proprietary_seen >> PROPRIETARY_REPEAT_PATTERN) & 1u) != 0u ? TEMPLATE_VALUE_REPEAT : TEMPLATE_VALUE_FILL;
        p->value = fcp->pattern;
        p->value_len = fcp->pattern_len;
    }
}

/*
 * The members of ProprietaryInfo for a BER-TLV file (TCA v3.4.1, the File type): no maximum file
 * size unless one is given, and fileDetails '01', DER coding, which is the only coding this card
 * keeps; a pattern is no content of such a file (TS 102 222 v17.1 clause 6.3, NOTE 1 of the
 * proprietary TLVs).
 */
static bool plan_ber(const urdos_install_fcp *fcp, plan *p)
{
    if (((fcp->proprietary_seen >> PROPRIETARY_MAXIMUM_FILE_SIZE) & 1u) != 0u) {
        p->max_size = fcp->max_size;
    }
    if (((fcp->proprietary_seen >> PROPRIETARY_FILE_DETAILS) & 1u) != 0u && fcp->file_details != 0x01u) {
        return false;
    }
    return fcp->pattern_len == 0u;
}

/* A plan of an EF without the sizes it needs: "the file creation will fail" (clause 8.3.3). */
static bool plan_lacks_size(const plan *p)
{
    switch (p->kind) {
    case TEMPLATE_BER_TLV:
        return p->size == 0u && p->max_size == 0u;
    case TEMPLATE_TRANSPARENT:
        return p->size == 0u;
    default:
        return p->size == 0u || p->record_length == 0u;
    }
}

static void annex_h_sfi(const urdos_install *install, plan *p);

/* Make the file of a plan. link: the EF whose content it shares, or URDOS_NODE_NONE. */
static outcome make(urdos_install *install, const plan *p, const urdos_install_fcp *fcp, urdos_node link, urdos_node *made)
{
    urdos_install_files *files = files_of(install);
    urdos_file_spec spec;
    urdos_fs_error error;
    urdos_file_info info;

    memset(&spec, 0, sizeof(spec));
    spec.shareable = p->shareable;
    spec.fid = p->fid;
    spec.parent = p->parent;
    spec.lcs = p->lcs;
    spec.arr_fid = p->arr_fid;
    spec.arr_record = p->arr_record;
    spec.link = link;
    switch (p->kind) {
    case TEMPLATE_MF:
        spec.kind = URDOS_FILE_MF;
        spec.parent = URDOS_NODE_NONE;
        break;
    case TEMPLATE_DF:
        spec.kind = URDOS_FILE_DF;
        break;
    case TEMPLATE_ADF:
        spec.kind = URDOS_FILE_ADF;
        spec.fid = 0;
        spec.df_name = fcp->name;
        spec.df_name_len = fcp->name_len;
        break;
    case TEMPLATE_TRANSPARENT:
        spec.kind = URDOS_FILE_EF_TRANSPARENT;
        spec.size = p->size;
        break;
    case TEMPLATE_BER_TLV:
        spec.kind = URDOS_FILE_EF_BER_TLV;
        spec.size = p->size;
        spec.max_size = p->max_size;
        break;
    default:
        spec.kind = (p->kind == TEMPLATE_LINEAR_FIXED) ? URDOS_FILE_EF_LINEAR_FIXED : URDOS_FILE_EF_CYCLIC;
        spec.record_length = p->record_length;
        /* A whole number of records, of which a file has at most 254. */
        if (link == URDOS_NODE_NONE && (p->record_length == 0u || p->size % p->record_length != 0u || p->size / p->record_length > URDOS_RECORDS_MAX)) {
            (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            return ENDED;
        }
        spec.record_count = (uint8_t)((p->record_length != 0u) ? (p->size / p->record_length) : 0u);
        break;
    }
    if (urdos_fs_is_directory(spec.kind)) {
        spec.pin_refs = fcp->pins;
        spec.pin_ref_count = fcp->pin_count;
    } else {
        plan fixed = *p;

        /*
         * SGP.22 v2.7 clause 3.4.3 (page 112): "EFENV-CLASSES SHALL never be present in any Profile Package, however if
         * present, it SHALL be ignored by the eUICC when installing the Profile" (EF '2F07' under the MF, TS 102 221
         * v18.4 clause 13.6): not made, nothing said, its content goes nowhere.
         */
        if (p->fid == FID_ENV_CLASSES && p->parent == urdos_fs_mf(install->fs)) {
            files->lost = true;
            files->file = URDOS_NODE_NONE;
            files->stage = STAGE_MADE;
            return NOT_MADE;
        }
        annex_h_sfi(install, &fixed);
        spec.sfi_mode = fixed.sfi_mode;
        spec.sfi = fixed.sfi;
        spec.special = p->special;
    }
    /* TS 102 221 v18.4 clause 8.3 whole: a FID that would make SELECT by FID ambiguous is a bad value. */
    error = (spec.kind != URDOS_FILE_MF && spec.kind != URDOS_FILE_ADF && urdos_fs_fid_collides(install->fs, spec.parent, spec.fid))
                ? URDOS_FS_ERR_DUPLICATE_FID
                : urdos_fs_create(install->fs, &spec, made);
    if (error != URDOS_FS_OK) {
        (void)storage_trouble(install, error);
        return ENDED;
    }
    files->stage = STAGE_MADE;
    files->lost = false;
    files->pointer = 0;
    if (urdos_fs_is_directory(spec.kind)) {
        files->file = URDOS_NODE_NONE;
        files->file_size = 0;
        if (files->first_directory == URDOS_NODE_NONE) {
            files->first_directory = *made;
        }
        if (spec.kind == URDOS_FILE_MF) {
            files->made_mf = true;
        }
        /* The PINs its PIN status template names (clause 8.11, pin-code-missing). */
        return urdos_pkg_directory_made(install, *made) ? MADE : ENDED;
    }
    if (!urdos_fs_info(install->fs, *made, &info)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
        return ENDED;
    }
    files->file = *made;
    files->file_size = info.size;
    urdos_services_note_writer(&install->service_writers, install->fs, *made, install->element, install->identification, install->identified,
                               install->mandated, install->place);
    /* A BER-TLV body is made empty, 'FF' to its end (urdos/bertlv.h); what a profile writes there are objects. */
    if (link == URDOS_NODE_NONE && info.kind != URDOS_FILE_EF_BER_TLV &&
        !fill(install, *made, info.size, (info.record_length != 0u) ? info.record_length : info.size, p->value_kind, p->value, p->value_len)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
        return ENDED;
    }
    return MADE;
}

/* An application is known by the identifier its profile gave it, for the paths that follow. */
static bool remember_application(urdos_install *install, uint16_t fid, urdos_node node)
{
    urdos_install_files *files = files_of(install);

    if (files->application_count == URDOS_INSTALL_APPLICATIONS) {
        return false;
    }
    for (uint8_t i = 0; i < files->application_count; i++) {
        if (files->applications[i].fid == fid) {
            return false;
        }
    }
    files->applications[files->application_count].fid = fid;
    files->applications[files->application_count].node = node;
    files->application_count++;
    return true;
}

/* ---- a file of a template (clause 8.3.3) ---- */

static const template_info *template_at_hand(urdos_install *install)
{
    return &TEMPLATES[files_of(install)->template_index];
}

/* The directory of a template's file: made, named and not made, or missing. */
static bool template_parent(urdos_install *install, const template_file *row, urdos_node *parent, bool *lost)
{
    urdos_install_files *files = files_of(install);
    const template_info *info = template_at_hand(install);

    *lost = false;
    if (row->parent == TEMPLATE_PLACE) {
        /* An application stands under the MF, also in the template that makes the MF (the IoT one's ADF USIM). */
        *parent = (info->place == TEMPLATE_IN_APPLICATION) ? files->application
                                                           : ((info->place == TEMPLATE_IN_MF || row->kind == TEMPLATE_ADF) ? urdos_fs_mf(install->fs)
                                                                                                                         : URDOS_NODE_NONE);
        return true;
    }
    for (uint8_t i = 0; i < files->directory_count; i++) {
        if (files->directories[i].row == (uint16_t)(info->first + row->parent)) {
            *parent = files->directories[i].node;
            *lost = *parent == URDOS_NODE_NONE;
            return true;
        }
    }
    /* "take care to not instantiate files within a DF without instantiating the DF before" (clause 8.3.1) */
    return false;
}

/*
 * Make the file of a template's row with what the profile gives for it (fcp, or NULL for none),
 * under the next file identifier of Figure 2.
 */
/*
 * The files of a template that need the operating system: "Files EF GBABP, EF MSK, EF MUK, EF GBANL and EF NAFKCA are
 * associated with services which require support at the eUICC operating system level. So, even if indicated in the
 * Profile, the creation of these files shall be skipped by the eUICC if these functionalities are not supported", and
 * answered feature-not-supported with additional-information '1' if GBA is not supported, '2' if MBMS is not and '3'
 * if both are not (TCA v3.4.1 clause 9.5.2, pages 81, 85 and 88, every version of the optional USIM template; v2.3.1
 * page 66); the ISIM's EF GBABP, EF GBANL and EF NAFKCA with '1' alone (v3.4.1 clause 9.6.2, pages 96 and 97; v2.3.1
 * page 70). By the template's own identifier of the file, whatever FID the profile gives it. The value says what the
 * card lacks of the two, once per element at the first file skipped. Bits of ADDITIONAL_*: 1 GBA, 2 MBMS.
 */
enum { NEEDS_GBA = 1u, NEEDS_MBMS = 2u };

static unsigned os_service_of(uint8_t element, uint16_t fid)
{
    if (element == URDOS_SAIP_ELEMENT_OPT_USIM) {
        switch (fid) {
        case 0x6FD6u: /* EF GBABP */
        case 0x6FDAu: /* EF GBANL */
        case 0x6FDDu: /* EF NAFKCA */
            return NEEDS_GBA;
        case 0x6FD7u: /* EF MSK */
        case 0x6FD8u: /* EF MUK */
            return NEEDS_MBMS;
        default:
            return 0u;
        }
    }
    if (element == URDOS_SAIP_ELEMENT_OPT_ISIM) {
        switch (fid) {
        case 0x6FD5u: /* EF GBABP */
        case 0x6FD7u: /* EF GBANL */
        case 0x6FDDu: /* EF NAFKCA */
            return NEEDS_GBA;
        default:
            return 0u;
        }
    }
    return 0u;
}

/* What the card lacks of the services the element's files may need, as additional-information has it. */
static unsigned os_services_lacking(uint8_t element)
{
    unsigned lacking = (URDOS_HAS_AKA_GBA ? 0u : NEEDS_GBA);

    if (element == URDOS_SAIP_ELEMENT_OPT_USIM && !URDOS_HAS_AKA_MBMS) {
        lacking |= NEEDS_MBMS;
    }
    return lacking;
}

/*
 * ---- what the IoT Minimal Profile's templates leave to their notes (Annex A clause 9.10, pages 105 to 108) ----
 * "Note 1: The default value of pinStatusTemplateDO is '010A'" (the MF; DF 5GS and DF SAIP of PE-OPT-IoT, page 107);
 * "Note 2: The default value of pinStatusTemplateDO is '01810A'" (the ADF USIM); "Note 4: The default AID shall be set by
 * concatenating the default RID ('A000000087') with the PIX supplied in the Profile header ... The default content and
 * the length of the EF DIR shall be set accordingly"; "Note 3: The default content of this file is the value provided
 * in Profile Header PE (correctly formatted)"; "Note 5: By default, eUICC sets a linkPath to '2F06'"; "Note 7: The
 * default content of this file is described in 9.10.3". fileID, dfName and pinStatusTemplateDO "are mandatory for Full
 * Profiles and conditional for IoT Minimal Profiles" (clause 8.3.3, Note 4, page 30).
 */
static const uint8_t IOT_PINS_DIRECTORY[] = { 0x01u, 0x0Au };
static const uint8_t IOT_PINS_USIM[] = { 0x01u, 0x81u, 0x0Au };
static const uint8_t IOT_RID[] = { 0xA0u, 0x00u, 0x00u, 0x00u, 0x87u };
#define IOT_NOTE_ICCID 3u
#define IOT_NOTE_DIR 4u
#define IOT_NOTE_ARR 7u
#define FID_ARR_AT_MF 0x2F06u
#define FID_ARR_IN_ADF 0x6F06u
#define FID_DF_5GS 0x5FC0u
#define FID_DF_SAIP 0x5FD0u

/*
 * "The default content of EF-ARR '2F06' in 9.10.1 is made up of the access rules listed in the table above, truncated
 * or padded with "FF...FF" as required according to the number of records and record size" (clause 9.10.3, pages 107 and
 * 108): one record per rule, by its number. Rule 7 is the one of the MF, the ADF and the DFs.
 */
static const uint8_t IOT_RULES[] = {
    /* 1: READ ALWAYS, UPDATE PIN 1, ACTIVATE, DEACTIVATE and DELETE ADM 1 */
    0x80u, 0x01u, 0x01u, 0x90u, 0x00u, 0x80u, 0x01u, 0x02u, 0xA4u, 0x06u, 0x83u, 0x01u, 0x01u, 0x95u, 0x01u, 0x08u,
    0x80u, 0x01u, 0x58u, 0xA4u, 0x06u, 0x83u, 0x01u, 0x0Au, 0x95u, 0x01u, 0x08u,
    /* 2: READ PIN 1, the rest ADM 1 */
    0x80u, 0x01u, 0x01u, 0xA4u, 0x06u, 0x83u, 0x01u, 0x01u, 0x95u, 0x01u, 0x08u, 0x80u, 0x01u, 0x5Au, 0xA4u, 0x06u,
    0x83u, 0x01u, 0x0Au, 0x95u, 0x01u, 0x08u,
    /* 3: ADM 1 */
    0x80u, 0x01u, 0x5Bu, 0xA4u, 0x06u, 0x83u, 0x01u, 0x0Au, 0x95u, 0x01u, 0x08u,
    /* 4: READ and UPDATE PIN 1 */
    0x80u, 0x01u, 0x03u, 0xA4u, 0x06u, 0x83u, 0x01u, 0x01u, 0x95u, 0x01u, 0x08u, 0x80u, 0x01u, 0x58u, 0xA4u, 0x06u,
    0x83u, 0x01u, 0x0Au, 0x95u, 0x01u, 0x08u,
    /* 5: READ ALWAYS, the rest ADM 1 */
    0x80u, 0x01u, 0x01u, 0x90u, 0x00u, 0x80u, 0x01u, 0x5Au, 0xA4u, 0x06u, 0x83u, 0x01u, 0x0Au, 0x95u, 0x01u, 0x08u,
    /* 6: READ ALWAYS, ACTIVATE and DEACTIVATE ADM 1, UPDATE and DELETE NEVER */
    0x80u, 0x01u, 0x01u, 0x90u, 0x00u, 0x80u, 0x01u, 0x18u, 0xA4u, 0x06u, 0x83u, 0x01u, 0x0Au, 0x95u, 0x01u, 0x08u,
    0x80u, 0x01u, 0x42u, 0x97u, 0x00u,
    /* 7: the MF, ADF and DF rule: ADM 1, TERMINATE NEVER */
    0x80u, 0x01u, 0x5Eu, 0xA4u, 0x06u, 0x83u, 0x01u, 0x0Au, 0x95u, 0x01u, 0x08u,
    /* 8: READ PIN 1, UPDATE PIN 2 (the local PIN1, note 1), the rest ADM 1 */
    0x80u, 0x01u, 0x01u, 0xA4u, 0x06u, 0x83u, 0x01u, 0x01u, 0x95u, 0x01u, 0x08u, 0x80u, 0x01u, 0x02u, 0xA4u, 0x06u,
    0x83u, 0x01u, 0x81u, 0x95u, 0x01u, 0x08u, 0x80u, 0x01u, 0x58u, 0xA4u, 0x06u, 0x83u, 0x01u, 0x0Au, 0x95u, 0x01u,
    0x08u,
};
/* Where each rule ends in IOT_RULES. */
static const uint8_t IOT_RULE_ENDS[] = { 27u, 49u, 60u, 82u, 98u, 119u, 130u, 163u };

_Static_assert(sizeof(IOT_RULES) == 163u, "the eight rules of clause 9.10.3");

/* The directory defaults the notes give (fcp is the Fcp being completed: the profile's, or an empty one). */
static void iot_directory_defaults(urdos_install *install, const template_file *row, urdos_install_fcp *fcp)
{
    const uint8_t *pins = NULL;
    uint8_t pins_len = 0u;

    if (install->element == URDOS_SAIP_ELEMENT_IOT && row->kind == TEMPLATE_MF) {
        pins = IOT_PINS_DIRECTORY;
        pins_len = sizeof(IOT_PINS_DIRECTORY);
    } else if (install->element == URDOS_SAIP_ELEMENT_IOT && row->kind == TEMPLATE_ADF) {
        pins = IOT_PINS_USIM;
        pins_len = sizeof(IOT_PINS_USIM);
        if (!HAS(fcp, FCP_DF_NAME) && install->header.pix_len != 0u) {
            memcpy(fcp->name, IOT_RID, sizeof(IOT_RID));
            memcpy(&fcp->name[sizeof(IOT_RID)], install->header.pix, install->header.pix_len);
            fcp->name_len = (uint8_t)(sizeof(IOT_RID) + install->header.pix_len);
            fcp->seen = (uint16_t)(fcp->seen | (1u << FCP_DF_NAME));
        }
        if (!HAS(fcp, FCP_FILE_ID)) {
            fcp->fid = row->fid;
            fcp->seen = (uint16_t)(fcp->seen | (1u << FCP_FILE_ID));
        }
    } else if (install->element == URDOS_SAIP_ELEMENT_OPT_IOT && (row->fid == FID_DF_5GS || row->fid == FID_DF_SAIP)) {
        pins = IOT_PINS_DIRECTORY;
        pins_len = sizeof(IOT_PINS_DIRECTORY);
    }
    if (pins != NULL && !HAS(fcp, FCP_PIN_STATUS_TEMPLATE_DO)) {
        memcpy(fcp->pins, pins, pins_len);
        fcp->pin_count = pins_len;
        fcp->seen = (uint16_t)(fcp->seen | (1u << FCP_PIN_STATUS_TEMPLATE_DO));
    }
}

/* The size a note's content takes when the profile gives none: EF DIR's one record holds the ADF USIM's AID. */
static void iot_note_size(const urdos_install *install, const template_file *row, plan *p)
{
    if (row->value_kind == TEMPLATE_VALUE_NOTE && row->value == IOT_NOTE_DIR && p->record_length == 0u) {
        /* '61' L, '4F' L and the AID: four octets and 12 to 16 (TS 102 221 v18.4 clause 13.1, the application template). */
        p->record_length = (uint16_t)(4u + sizeof(IOT_RID) + install->header.pix_len);
        p->size = (uint32_t)p->record_length * (row->records != 0u ? row->records : 1u);
    }
}

/* The content a note gives, written over the file's 'FF' (the profile's content, if any, comes after it). */
static bool iot_note_content(urdos_install *install, const template_file *row, urdos_node made)
{
    urdos_file_info info;
    uint8_t record[64];

    if (row->value_kind != TEMPLATE_VALUE_NOTE || !urdos_fs_info(install->fs, made, &info)) {
        return row->value_kind != TEMPLATE_VALUE_NOTE;
    }
    if (row->value == IOT_NOTE_ICCID) {
        /* The header's ICCID is "non-swapped as per ITU E.118"; EF ICCID has each octet's digits swapped (TS 102 221 v18.4 clause 13.2). */
        uint8_t iccid[URDOS_INSTALL_ICCID_SIZE];
        uint32_t n = (info.size < sizeof(iccid)) ? info.size : (uint32_t)sizeof(iccid);

        for (size_t i = 0; i < sizeof(iccid); i++) {
            iccid[i] = (uint8_t)((install->header.iccid[i] << 4) | (install->header.iccid[i] >> 4));
        }
        return urdos_fs_write(install->fs, made, 0u, iccid, n);
    }
    if (row->value == IOT_NOTE_DIR) {
        uint8_t aid_len = (uint8_t)(sizeof(IOT_RID) + install->header.pix_len);
        uint8_t n = (uint8_t)(4u + aid_len);

        memset(record, 0xFF, sizeof(record));
        record[0] = 0x61u;
        record[1] = (uint8_t)(2u + aid_len);
        record[2] = 0x4Fu;
        record[3] = aid_len;
        memcpy(&record[4], IOT_RID, sizeof(IOT_RID));
        memcpy(&record[4u + sizeof(IOT_RID)], install->header.pix, install->header.pix_len);
        /* "truncated or padded with "FF...FF" per record" (clause 9.1, page 69). */
        return info.record_length == 0u || urdos_fs_write(install->fs, made, 0u, record, (n < info.record_length) ? n : info.record_length);
    }
    if (row->value == IOT_NOTE_ARR && info.record_length != 0u) {
        uint8_t count = (uint8_t)(info.size / info.record_length);
        uint8_t from = 0u;

        for (uint8_t i = 0; i < count && i < sizeof(IOT_RULE_ENDS); i++) {
            uint32_t n = (uint32_t)IOT_RULE_ENDS[i] - from;

            if (!urdos_fs_write(install->fs, made, (uint32_t)i * info.record_length, &IOT_RULES[from], (n < info.record_length) ? n : info.record_length)) {
                return false;
            }
            from = IOT_RULE_ENDS[i];
        }
        return true;
    }
    return true;
}

/*
 * TS 31.102 v19.5 Annex H (pages 396 to 398) fixes the SFI of four EFs whose clause writes "SFI: Optional": "When used
 * the value '1C' shall be used as SFI for EFACM" (H.1 and its NOTE), '06' and '07' for EF V2XP_PC5 and EF V2XP_Uu (H.8),
 * '0B' for EF URSP (H.9). Where such a file has an SFI, it is that one, whichever the profile, the template or the rule
 * "SFI is calculated from FID" (clause 8.3.2) would have given; a file the profile gives no SFI keeps none.
 */
static void annex_h_sfi(const urdos_install *install, plan *p)
{
    urdos_file_info parent;
    urdos_file_info above;
    bool above_known;
    uint8_t sfi = 0u;

    if (p->sfi_mode == URDOS_SFI_NONE || !urdos_fs_info(install->fs, p->parent, &parent)) {
        return;
    }
    above_known = urdos_fs_info(install->fs, parent.parent, &above);
    if (parent.kind == URDOS_FILE_ADF && p->fid == 0x6F39u && urdos_naa_of(install->fs, p->parent) == URDOS_NAA_USIM) {
        sfi = 0x1Cu; /* EF ACM, ADF USIM (clause 4.2.9) */
    } else if (parent.kind == URDOS_FILE_DF && parent.fid == 0x5F3Eu && above_known && above.fid == 0x7F10u && (p->fid == 0x4F03u || p->fid == 0x4F04u)) {
        sfi = (p->fid == 0x4F03u) ? 0x06u : 0x07u; /* EF V2XP_PC5 and EF V2XP_Uu, DF TELECOM/DF V2X (clauses 4.6.5.4 and 4.6.5.5) */
    } else if (parent.kind == URDOS_FILE_DF && parent.fid == FID_DF_5GS && p->fid == 0x4F0Bu && above_known && above.kind == URDOS_FILE_ADF &&
               urdos_naa_of(install->fs, parent.parent) == URDOS_NAA_USIM) {
        sfi = 0x0Bu; /* EF URSP, ADF USIM/DF 5GS (clause 4.4.11.12) */
    }
    if (sfi != 0u) {
        p->sfi_mode = URDOS_SFI_EXPLICIT;
        p->sfi = sfi;
    }
}

static outcome template_make(urdos_install *install, const template_file *row, const urdos_install_fcp *fcp)
{
    urdos_install_files *files = files_of(install);
    const template_info *info = template_at_hand(install);
    plan p;
    urdos_node made = URDOS_NODE_NONE;
    urdos_node link = URDOS_NODE_NONE;
    bool directory = row->kind == TEMPLATE_MF || row->kind == TEMPLATE_DF || row->kind == TEMPLATE_ADF;
    /* EF UMPC: "the eUICC may ignore any modification provided by the Profile or by the MF template ... except for the content of the second byte". */
    bool platform = row->value_kind == TEMPLATE_VALUE_PLATFORM;
    bool lost;
    outcome result;

    memset(&p, 0, sizeof(p));
    p.kind = row->kind;
    if (!template_parent(install, row, &p.parent, &lost)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        return ENDED;
    }
    if (lost) {
        /* Under a directory that was not made nothing is made. */
        files->lost = true;
        files->file = URDOS_NODE_NONE;
        files->stage = STAGE_MADE;
        return NOT_MADE;
    }
    if ((os_service_of(info->element, row->fid) & os_services_lacking(info->element)) != 0u) {
        /* Not made, and its content goes nowhere (the file is lost to what follows in its member). */
        if (!files->os_files_answered) {
            files->os_files_answered = true;
            if (!urdos_pkg_answer_part(install, URDOS_PE_FEATURE_NOT_SUPPORTED, (uint8_t)os_services_lacking(info->element))) {
                return ENDED;
            }
        }
        files->lost = true;
        files->file = URDOS_NODE_NONE;
        files->stage = STAGE_MADE;
        return NOT_MADE;
    }
    if (directory && (install->element == URDOS_SAIP_ELEMENT_IOT || install->element == URDOS_SAIP_ELEMENT_OPT_IOT)) {
        /* The Fcp being completed with what the notes give: the profile's, or an empty one in its place. */
        if (fcp == NULL) {
            memset(&files->fcp, 0, sizeof(files->fcp));
            files->fcp.lcs = URDOS_LCS_ACTIVATED;
        }
        iot_directory_defaults(install, row, &files->fcp);
        fcp = &files->fcp;
    }
    if (row->kind == TEMPLATE_MF && files->mf_early) {
        /* The MF the codes before PE-IoT were made in is this one; what the profile would change of it comes too late. */
        if (fcp != NULL && (fcp->seen & (uint16_t)~(1u << FCP_PIN_STATUS_TEMPLATE_DO)) != 0u) {
            (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            return ENDED;
        }
        files->directories[files->directory_count].row = files->row;
        files->directories[files->directory_count].node = urdos_fs_mf(install->fs);
        files->directory_count++;
        files->stage = STAGE_MADE;
        files->file = URDOS_NODE_NONE;
        if (files->first_directory == URDOS_NODE_NONE) {
            files->first_directory = urdos_fs_mf(install->fs);
        }
        return MADE;
    }
    /* A DF the template gives no identifier: "Parameters: FID" (DF EAP, Annex A clause 9.8, page 103). */
    if (row->kind == TEMPLATE_DF && row->fid == 0u && (fcp == NULL || !HAS(fcp, FCP_FILE_ID))) {
        (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        return ENDED;
    }
    /* "FID given?": the profile's identifier, else the next one of the template's. */
    if (fcp != NULL && HAS(fcp, FCP_FILE_ID)) {
        files->next_fid = fcp->fid;
    }
    p.fid = files->next_fid;
    files->next_fid++;
    p.shareable = true;
    p.lcs = URDOS_LCS_ACTIVATED;
    p.arr_record = row->arr;
    if (fcp != NULL) {
        /* What the table of clause 8.3.3 forbids for a file of this kind. */
        bool forbidden = directory ? (HAS(fcp, FCP_FILE_DESCRIPTOR) || HAS(fcp, FCP_EF_FILE_SIZE) || HAS(fcp, FCP_SHORT_EFID) ||
                                      HAS(fcp, FCP_PROPRIETARY_EFINFO) || (HAS(fcp, FCP_LINK_PATH) && fcp->link_len != 0u) ||
                                      (row->kind != TEMPLATE_ADF && HAS(fcp, FCP_DF_NAME)))
                                   : (HAS(fcp, FCP_DF_NAME) || HAS(fcp, FCP_PIN_STATUS_TEMPLATE_DO));

        if (forbidden) {
            (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
            return ENDED;
        }
    }
    if (!plan_common(install, fcp, &p)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        return ENDED;
    }
    if (directory) {
        /* The PIN status template is the profile's to give, and an application's name and identifier too (M in the table). */
        if (fcp == NULL || !HAS(fcp, FCP_PIN_STATUS_TEMPLATE_DO) ||
            (row->kind == TEMPLATE_ADF && (!HAS(fcp, FCP_DF_NAME) || !HAS(fcp, FCP_FILE_ID))) || (row->kind == TEMPLATE_MF && p.fid != URDOS_FID_MF)) {
            (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            return ENDED;
        }
        result = make(install, &p, fcp, URDOS_NODE_NONE, &made);
        if (result != MADE) {
            return result;
        }
        if (files->directory_count == URDOS_INSTALL_DIRECTORIES ||
            (row->kind == TEMPLATE_ADF && !remember_application(install, fcp->fid, made))) {
            (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            return ENDED;
        }
        files->directories[files->directory_count].row = files->row;
        files->directories[files->directory_count].node = made;
        files->directory_count++;
        if (row->kind == TEMPLATE_ADF) {
            files->application = made;
            /* The ADF USIM of PE-IoT is a USIM for what follows it (PE-OPT-USIM may follow, TCA test case 8.2.13.4). */
            files->application_element = (info->element == URDOS_SAIP_ELEMENT_IOT) ? URDOS_SAIP_ELEMENT_USIM : info->element;
            if (info->element == URDOS_SAIP_ELEMENT_IOT) {
                files->iot_usim = made;
            }
        }
        return MADE;
    }
    if (row->kind == TEMPLATE_BER_TLV && !URDOS_HAS_BER_TLV) {
        /* "the installation shall continue without creating the BER-TLV file" (clause 8.2.1). */
        return lacking_feature(install);
    }
    /* An EF: its sizes are the template's unless the profile gives others. */
    p.sfi_mode = (row->sfi != 0u) ? URDOS_SFI_EXPLICIT : URDOS_SFI_NONE;
    p.sfi = row->sfi;
    p.special = ((row->flags & TEMPLATE_HIGH_UPDATE) != 0u) ? SPECIAL_HIGH_UPDATE : 0x00u;
    p.value_kind = row->value_kind;
    p.value = &TEMPLATE_VALUES[row->value];
    p.value_len = row->value_len;
    p.record_length = (row->kind == TEMPLATE_LINEAR_FIXED || row->kind == TEMPLATE_CYCLIC) ? row->size : 0u;
    p.size = (row->kind == TEMPLATE_LINEAR_FIXED || row->kind == TEMPLATE_CYCLIC) ? (uint32_t)row->size * row->records : row->size;
    /* The IoT template's EF ARR under the ADF USIM: "By default, eUICC sets a linkPath to '2F06'" (note 5); an empty linkPath makes it an independent file. */
    if (install->element == URDOS_SAIP_ELEMENT_IOT && row->fid == FID_ARR_IN_ADF && (fcp == NULL || !HAS(fcp, FCP_LINK_PATH))) {
        link = urdos_fs_child(install->fs, urdos_fs_mf(install->fs), FID_ARR_AT_MF);
        if (link == URDOS_NODE_NONE) {
            (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            return ENDED;
        }
    }
    if (fcp != NULL) {
        if (!platform && HAS(fcp, FCP_LINK_PATH) && fcp->link_len != 0u) {
            /* A link takes its structure and size from the file it shares (note 1 of the table). */
            urdos_file_info target;

            link = resolve(install, fcp->link, fcp->link_len);
            if (link == URDOS_NODE_NONE || !urdos_fs_info(install->fs, link, &target) || !urdos_fs_is_ef(target.kind)) {
                (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
                return ENDED;
            }
        }
        if (HAS(fcp, FCP_FILE_DESCRIPTOR) && link == URDOS_NODE_NONE) {
            bool record_based = row->kind == TEMPLATE_LINEAR_FIXED || row->kind == TEMPLATE_CYCLIC;
            uint8_t structure = (row->kind == TEMPLATE_TRANSPARENT)
                                    ? DESCRIPTOR_TRANSPARENT
                                    : ((row->kind == TEMPLATE_BER_TLV) ? DESCRIPTOR_BER_TLV
                                                                       : ((row->kind == TEMPLATE_LINEAR_FIXED) ? DESCRIPTOR_LINEAR_FIXED : DESCRIPTOR_CYCLIC));

            /* "Changing the file type (byte 1 of fileDescriptor) as defined in the template is not allowed." */
            if ((fcp->descriptor[0] & (uint8_t)~DESCRIPTOR_SHAREABLE) != structure || fcp->descriptor_len != (record_based ? 4u : 2u)) {
                (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
                return ENDED;
            }
            p.shareable = (fcp->descriptor[0] & DESCRIPTOR_SHAREABLE) != 0u;
            if (record_based) {
                uint32_t records = (p.record_length != 0u) ? p.size / p.record_length : 0u;

                p.record_length = (uint16_t)(((uint16_t)fcp->descriptor[2] << 8) | fcp->descriptor[3]);
                p.size = records * p.record_length;
            }
        }
        if (HAS(fcp, FCP_EF_FILE_SIZE)) {
            p.size = fcp->size;
        }
        if (HAS(fcp, FCP_SHORT_EFID) && !plan_sfi(fcp, &p)) {
            (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            return ENDED;
        }
        if (HAS(fcp, FCP_PROPRIETARY_EFINFO)) {
            /* The members for a BER-TLV file have no meaning for another. */
            if (row->kind != TEMPLATE_BER_TLV &&
                (((fcp->proprietary_seen >> PROPRIETARY_MAXIMUM_FILE_SIZE) & 1u) != 0u || ((fcp->proprietary_seen >> PROPRIETARY_FILE_DETAILS) & 1u) != 0u)) {
                (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
                return ENDED;
            }
            if (row->kind == TEMPLATE_BER_TLV && !plan_ber(fcp, &p)) {
                (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
                return ENDED;
            }
            plan_proprietary(fcp, &p);
        }
    }
    iot_note_size(install, row, &p);
    /* What neither the template nor the profile gave: "the file creation will fail". */
    if (link == URDOS_NODE_NONE && plan_lacks_size(&p)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        return ENDED;
    }
    if (platform && p.size < row->size) {
        /*
         * Room for what the card says of itself, which is written when the package ends
         * (urdos_umpc_settle); a larger size the profile gives is kept, so that its content fits.
         */
        p.size = row->size;
    }
    if (p.value_kind == TEMPLATE_VALUE_PLATFORM || p.value_kind == TEMPLATE_VALUE_NO_TLV || p.value_kind == TEMPLATE_VALUE_NOTE) {
        p.value_kind = TEMPLATE_VALUE_NONE;
    }
    result = make(install, &p, fcp, link, &made);
    /* A note's content, unless the profile gave a pattern of its own ("shall overwrite the default content completely", clause 8.3.3). */
    if (result == MADE && link == URDOS_NODE_NONE && p.value_kind == TEMPLATE_VALUE_NONE && !iot_note_content(install, row, made)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
        return ENDED;
    }
    return result;
}

/* The rows a template element left out, up to the one it names next. */
static bool template_absent(urdos_install *install, uint16_t until)
{
    urdos_install_files *files = files_of(install);
    const template_info *info = template_at_hand(install);

    while (files->next_row < until) {
        const template_file *row = &TEMPLATE_FILES[files->next_row];

        /* A member the module does not mark OPTIONAL has to be there. */
        if ((row->flags & TEMPLATE_MEMBER_OPTIONAL) == 0u) {
            (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
            return false;
        }
        files->row = files->next_row;
        files->next_row++;
        /* "All the files described in these templates will be created, even if they are not listed" (clause 8.3.1). */
        if (info->by_default) {
            files->next_fid = row->fid;
            if (template_make(install, row, NULL) == ENDED) {
                return false;
            }
        }
    }
    return true;
}

/* ---- the members of Fcp, as they arrive ---- */

static void fcp_begins(urdos_install *install)
{
    urdos_install_files *files = files_of(install);

    memset(&files->fcp, 0, sizeof(files->fcp));
    files->fcp.lcs = URDOS_LCS_ACTIVATED;
    files->in_fcp = true;
    files->in_proprietary = false;
}

/* One member of Fcp or of the ProprietaryInfo in it. True when it was taken. */
static urdos_der_verdict fcp_member_event(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_files *files = files_of(install);
    urdos_install_fcp *fcp = &files->fcp;
    int member;

    /* No member of either is longer than a pattern, which comes whole. */
    if (event->kind == URDOS_DER_PIECE) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (files->in_proprietary) {
        member = proprietary_member(event->tag);
        if (member < 0 || event->kind != URDOS_DER_VALUE) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
        }
        if (fcp->proprietary_any && member <= fcp->proprietary_last) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        fcp->proprietary_any = true;
        fcp->proprietary_last = (uint8_t)member;
        fcp->proprietary_seen = (uint8_t)(fcp->proprietary_seen | (1u << member));
        switch (member) {
        case PROPRIETARY_SPECIAL_FILE_INFORMATION:
            if (event->size != 1u) {
                return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            }
            fcp->special = event->data[0];
            return URDOS_DER_GO;
        case PROPRIETARY_FILL_PATTERN:
        case PROPRIETARY_REPEAT_PATTERN:
            /* "only one of the parameters may be present" */
            if (event->size == 0u || event->size > URDOS_INSTALL_PATTERN_MAX || fcp->pattern_len != 0u) {
                return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            }
            memcpy(fcp->pattern, event->data, event->size);
            fcp->pattern_len = (uint8_t)event->size;
            return URDOS_DER_GO;
        case PROPRIETARY_MAXIMUM_FILE_SIZE: {
            uint32_t value = 0u;

            /* "Shall be encoded on the minimum number of octets possible (i.e. no leading bytes set to '00' are allowed)" */
            if (event->size == 0u || event->size > 4u || event->data[0] == 0x00u) {
                return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            }
            for (size_t i = 0; i < event->size; i++) {
                value = (value << 8) | event->data[i];
            }
            fcp->max_size = value;
            return URDOS_DER_GO;
        }
        case PROPRIETARY_FILE_DETAILS:
            if (event->size != 1u) {
                return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            }
            fcp->file_details = event->data[0];
            return URDOS_DER_GO;
        default:
            return URDOS_DER_GO;
        }
    }
    member = fcp_member(event->tag);
    if (member < 0) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (fcp->any && member <= fcp->last) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    fcp->any = true;
    fcp->last = (uint8_t)member;
    fcp->seen = (uint16_t)(fcp->seen | (1u << member));
    if (member == FCP_PROPRIETARY_EFINFO) {
        files->in_proprietary = true;
        return URDOS_DER_GO;
    }
    switch (member) {
    case FCP_FILE_DESCRIPTOR:
        if (event->size < 2u || event->size > 4u) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(fcp->descriptor, event->data, event->size);
        fcp->descriptor_len = (uint8_t)event->size;
        return URDOS_DER_GO;
    case FCP_FILE_ID:
        if (event->size != 2u) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        fcp->fid = (uint16_t)(((uint16_t)event->data[0] << 8) | event->data[1]);
        return URDOS_DER_GO;
    case FCP_DF_NAME:
        if (event->size < 5u || event->size > URDOS_DF_NAME_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(fcp->name, event->data, event->size);
        fcp->name_len = (uint8_t)event->size;
        return URDOS_DER_GO;
    case FCP_LCSI:
        /*
         * lcsi is "Coding according to ETSI TS 102 222" (TCA v3.4.1 clause 8.3.2), which has it "coded according
         * to ETSI TS 102 221" and "the status of the file after creation" (TS 102 222 v17.1 clause 6.3.2.2.1,
         * page 13): of TS 102 221 v18.4 Table 11.7b (page 99), the initialization state '03', the operational
         * states '04' to '07' and the termination state '0C' to '0F'. The file is made in the state given, a
         * terminated one too (what commands answer it is core/src/files.c's); "No information given", the
         * creation state, RFU and proprietary values are no state a file can be made in: out of acceptable range.
         */
        if (event->size != 1u || !(event->data[0] == 0x03u || (event->data[0] >= 0x04u && event->data[0] <= 0x07u) ||
                                   (event->data[0] >= 0x0Cu && event->data[0] <= 0x0Fu))) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        fcp->lcs = event->data[0];
        return URDOS_DER_GO;
    case FCP_SECURITY_ATTRIBUTES_REFERENCED:
        if (event->size != 1u && event->size != 3u) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(fcp->arr, event->data, event->size);
        fcp->arr_len = (uint8_t)event->size;
        return URDOS_DER_GO;
    case FCP_EF_FILE_SIZE:
        /* "on the minimum number of octets possible (i.e. no leading bytes set to '00' are allowed)" */
        if (event->size == 0u || event->size > 4u || event->data[0] == 0x00u) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        fcp->size = 0;
        for (uint32_t i = 0; i < event->size; i++) {
            fcp->size = (fcp->size << 8) | event->data[i];
        }
        return URDOS_DER_GO;
    case FCP_PIN_STATUS_TEMPLATE_DO:
        if (event->size == 0u || event->size > URDOS_PIN_REFS_MAX) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        /*
         * "Universal PIN is not supported" (clause 8.5.1, page 51), so no PE makes key reference '11':
         * a directory that names it breaks the "pinStatusTemplateDO usage rules", pin-code-missing.
         */
        if (memchr(event->data, URDOS_KEY_REF_UNIVERSAL_PIN, event->size) != NULL) {
            return urdos_pkg_give_up(install, URDOS_PE_PIN_CODE_MISSING);
        }
        memcpy(fcp->pins, event->data, event->size);
        fcp->pin_count = (uint8_t)event->size;
        return URDOS_DER_GO;
    case FCP_SHORT_EFID:
        if (event->size > 1u) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        fcp->sfi_len = (uint8_t)event->size;
        fcp->sfi = (event->size != 0u) ? event->data[0] : 0u;
        return URDOS_DER_GO;
    default:
        /* linkPath */
        if (event->size > URDOS_INSTALL_PATH_MAX || (event->size & 1u) != 0u) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        memcpy(fcp->link, event->data, event->size);
        fcp->link_len = (uint8_t)event->size;
        return URDOS_DER_GO;
    }
}

/* Content for the last file made, at the pointer. */
static urdos_der_verdict content(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_files *files = files_of(install);

    if (files->lost) {
        return URDOS_DER_GO;
    }
    if (files->file == URDOS_NODE_NONE) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    /* "writing a value beyond the file size will generate an error Invalid-parameter" (clause 8.3.5) */
    if (event->size > files->file_size || files->pointer > files->file_size - event->size) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (event->size != 0u && !urdos_fs_write(install->fs, files->file, files->pointer, event->data, event->size)) {
        return urdos_pkg_give_up(install, URDOS_PE_MEMORY_FAILURE);
    }
    files->pointer += event->size;
    urdos_services_note_writer(&install->service_writers, install->fs, files->file, install->element, install->identification, install->identified,
                               install->mandated, install->place);
    return URDOS_DER_GO;
}

/* fillFileOffset moves the pointer on from where it stands (the example of clause 8.3.5). */
static urdos_der_verdict offset(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_files *files = files_of(install);
    uint32_t value = 0;

    if (event->kind != URDOS_DER_VALUE || !urdos_der_unsigned(event->data, event->size, 0xFFFFu, &value)) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    if (files->lost) {
        return URDOS_DER_GO;
    }
    if (files->file == URDOS_NODE_NONE) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    {
        urdos_file_info info;

        /* A BER-TLV file: the objects are concatenated, and "fillFileOffset shall not be used". */
        if (!urdos_fs_info(install->fs, files->file, &info) || info.kind == URDOS_FILE_EF_BER_TLV) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
        }
    }
    if (value > files->file_size || files->pointer > files->file_size - value) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    files->pointer += value;
    return URDOS_DER_GO;
}

/* ---- a template element ---- */

static urdos_der_verdict template_named(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_files *files = files_of(install);
    const template_info *info = NULL;
    uint8_t wanted;

    if (event->kind == URDOS_DER_VALUE && (event->size == sizeof(TEMPLATE_ARCS) + 1u || event->size == sizeof(TEMPLATE_ARCS) + 2u) &&
        memcmp(event->data, TEMPLATE_ARCS, sizeof(TEMPLATE_ARCS)) == 0) {
        uint8_t arc = event->data[sizeof(TEMPLATE_ARCS)];
        uint8_t version = (event->size == sizeof(TEMPLATE_ARCS) + 2u) ? event->data[sizeof(TEMPLATE_ARCS) + 1u] : 1u;

        for (size_t i = 0; i < TEMPLATE_COUNT; i++) {
            if (TEMPLATES[i].arc == arc && TEMPLATES[i].version == version) {
                info = &TEMPLATES[i];
                files->template_index = (uint8_t)i;
            }
        }
    }
    if (info == NULL) {
        return urdos_pkg_answer(install, URDOS_PE_TEMPLATE_NOT_SUPPORTED) ? URDOS_DER_GO : URDOS_DER_STOP;
    }
    /* A template under the element of another. */
    if (info->element != install->element) {
        return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
    }
    /*
     * What has to be there before it (clause 8.1.3, the order of elements): PE-OPT-ISIM after an ADF ISIM; PE-EAP "after
     * creation of the ADF that supports the EAP feature", any application; PE-OPT-IoT "after PE-IoT"; the others after
     * an ADF USIM. PE-IoT makes the MF, unless the codes before it made it.
     */
    wanted = (install->element == URDOS_SAIP_ELEMENT_OPT_ISIM) ? URDOS_SAIP_ELEMENT_ISIM : URDOS_SAIP_ELEMENT_USIM;
    if ((info->place == TEMPLATE_IN_ROOT) != (urdos_fs_mf(install->fs) == URDOS_NODE_NONE || files->mf_early) ||
        (files->mf_early && install->element != URDOS_SAIP_ELEMENT_IOT && info->place == TEMPLATE_IN_ROOT) ||
        (info->place == TEMPLATE_IN_APPLICATION && files->application == URDOS_NODE_NONE) ||
        (info->place == TEMPLATE_IN_APPLICATION && install->element == URDOS_SAIP_ELEMENT_OPT_IOT &&
         (files->iot_usim == URDOS_NODE_NONE || files->application != files->iot_usim)) ||
        (info->place == TEMPLATE_IN_APPLICATION && install->element != URDOS_SAIP_ELEMENT_EAP && install->element != URDOS_SAIP_ELEMENT_OPT_IOT &&
         files->application_element != wanted)) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    files->template_known = true;
    files->next_row = info->first;
    files->directory_count = 0;
    return URDOS_DER_GO;
}

/* The "File" of a template's file ends: by Figure 2, an empty one makes the file as the template has it. */
static urdos_der_verdict template_file_ends(urdos_install *install)
{
    urdos_install_files *files = files_of(install);
    const template_info *info = template_at_hand(install);

    /*
     * doNotCreate "has no effect for the creation of files in the MF" (TCA v3.4.1 clause 8.3.2, page 27): the MF
     * and the files directly under it of a template that makes the MF, and the IoT template's ADF USIM, which
     * stands under the MF too. The files of that ADF are not in the MF, and doNotCreate leaves them out (it took
     * the whole IoT template for the MF's before; tests/test_pkg_t20.py part 5, clause 9.10.3.2's package).
     */
    bool in_mf = info->place == TEMPLATE_IN_ROOT &&
                 (TEMPLATE_FILES[files->row].kind == TEMPLATE_MF || TEMPLATE_FILES[files->row].kind == TEMPLATE_ADF ||
                  TEMPLATE_FILES[files->row].parent == 0u);

    if (files->stage == STAGE_START || (files->stage == STAGE_NOT_TO_BE_MADE && in_mf)) {
        if (template_make(install, &TEMPLATE_FILES[files->row], NULL) == ENDED) {
            return URDOS_DER_STOP;
        }
    }
    return URDOS_DER_GO;
}

static urdos_der_verdict template_file_event(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_files *files = files_of(install);
    const template_file *row = &TEMPLATE_FILES[files->row];

    if (files->in_fcp) {
        if (event->kind == URDOS_DER_LEAVE) {
            if (files->in_proprietary) {
                files->in_proprietary = false;
                return URDOS_DER_GO;
            }
            files->in_fcp = false;
            return (template_make(install, row, &files->fcp) == ENDED) ? URDOS_DER_STOP : URDOS_DER_GO;
        }
        return fcp_member_event(install, event);
    }
    /* Nothing follows doNotCreate. */
    if (files->stage == STAGE_NOT_TO_BE_MADE) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    switch ((int)event->tag) {
    case FILE_DO_NOT_CREATE_TAG:
        if (event->length != 0u || files->stage != STAGE_START) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        files->stage = STAGE_NOT_TO_BE_MADE;
        return URDOS_DER_GO;
    case FILE_FILE_DESCRIPTOR_TAG:
        fcp_begins(install);
        return URDOS_DER_GO;
    case FILE_FILL_FILE_OFFSET_TAG:
    case FILE_FILL_FILE_CONTENT_TAG:
        /* Content before any Fcp: the file is made as the template has it. */
        if (files->stage == STAGE_START && template_make(install, row, NULL) == ENDED) {
            return URDOS_DER_STOP;
        }
        return (event->tag == (urdos_der_tag)FILE_FILL_FILE_OFFSET_TAG) ? offset(install, event) : content(install, event);
    default:
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
}

urdos_der_verdict urdos_pkg_template_event(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_files *files = files_of(install);
    const template_info *info;
    uint32_t number = URDOS_DER_NUMBER(event->tag);
    uint16_t row;

    if (event->depth > 2u) {
        return template_file_event(install, event);
    }
    if (event->kind == URDOS_DER_LEAVE) {
        return template_file_ends(install);
    }
    if (!files->template_known) {
        /* templateID is the member after the header (clause 8.3.4). */
        if (event->kind == URDOS_DER_ENTER || URDOS_DER_FORM(event->tag) != URDOS_DER_CONTEXT || number != 1u) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        if (event->kind == URDOS_DER_PIECE && event->at != 0u) {
            return URDOS_DER_GO;
        }
        install->any_member = true;
        install->last_member = 1;
        return template_named(install, event);
    }
    /* A "File": a constructed value under its member's tag, in the order of the module. */
    if (event->kind != URDOS_DER_ENTER || URDOS_DER_FORM(event->tag) != URDOS_DER_CONTEXT_CONSTRUCTED) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (number <= install->last_member) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    install->last_member = (number < 0xFFu) ? (uint8_t)number : 0xFFu;
    info = template_at_hand(install);
    for (row = files->next_row; row < info->first + info->count && TEMPLATE_FILES[row].member != number; row++) {
    }
    if (row == info->first + info->count) {
        /* A member this version of the template does not have. */
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
    if (!template_absent(install, row)) {
        return URDOS_DER_STOP;
    }
    files->row = row;
    files->next_row = (uint16_t)(row + 1u);
    files->stage = STAGE_START;
    files->lost = false;
    files->in_fcp = false;
    files->file = URDOS_NODE_NONE;
    files->next_fid = TEMPLATE_FILES[row].fid;
    return URDOS_DER_GO;
}

urdos_der_verdict urdos_pkg_template_ends(urdos_install *install)
{
    urdos_install_files *files = files_of(install);
    const template_info *info;

    if (!files->template_known) {
        /* An element without its template. */
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    info = template_at_hand(install);
    if (!template_absent(install, (uint16_t)(info->first + info->count))) {
        return URDOS_DER_STOP;
    }
    if (files->first_directory != URDOS_NODE_NONE) {
        /* "Exceptionally, for IoT Minimal Profile, the "PIN Context" after the use of PE IoT shall be set to ADF USIM instead of the MF" (clause 8.5.1). */
        files->pin_context = (install->element == URDOS_SAIP_ELEMENT_IOT && files->iot_usim != URDOS_NODE_NONE) ? files->iot_usim : files->first_directory;
        install->secrets.codes_for_context = false;
    }
    files->mf_early = false;
    return URDOS_DER_GO;
}

/*
 * The MF of an IoT Minimal Profile for the codes that come before PE-IoT: "right after the Profile header" (clauses
 * 8.5.1 and 8.5.2, pages 53 and 54), as the first row of the IoT template has it.
 */
bool urdos_pkg_iot_mf(urdos_install *install)
{
    urdos_install_files *files = files_of(install);
    const template_file *row = NULL;
    plan p;
    urdos_node made = URDOS_NODE_NONE;
    uint8_t saved = install->element;

    for (size_t i = 0; i < TEMPLATE_COUNT && row == NULL; i++) {
        if (TEMPLATES[i].element == URDOS_SAIP_ELEMENT_IOT) {
            row = &TEMPLATE_FILES[TEMPLATES[i].first];
        }
    }
    if (row == NULL || row->kind != TEMPLATE_MF || urdos_fs_mf(install->fs) != URDOS_NODE_NONE) {
        (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        return false;
    }
    memset(&files->fcp, 0, sizeof(files->fcp));
    install->element = URDOS_SAIP_ELEMENT_IOT;
    iot_directory_defaults(install, row, &files->fcp);
    install->element = saved;
    memset(&p, 0, sizeof(p));
    p.kind = TEMPLATE_MF;
    p.parent = URDOS_NODE_NONE;
    p.fid = URDOS_FID_MF;
    p.shareable = true;
    p.lcs = URDOS_LCS_ACTIVATED;
    p.arr_fid = ARR_AT_MF;
    p.arr_record = row->arr;
    if (make(install, &p, &files->fcp, URDOS_NODE_NONE, &made) != MADE) {
        return false;
    }
    files->mf_early = true;
    files->made_mf = false;
    files->pin_context = made;
    install->secrets.codes_for_context = false;
    return true;
}

/* ---- generic file management (clause 8.3.5) ---- */

/*
 * A DF link (TCA v3.4.1 clause 8.3.5, the column "Create DF Link" of its table, page 46; the profile header's service
 * dfLink and UICCCapability dfLinkSupport(20), clauses 8.2.1 and 8.2.2): a DF of its own identifier, access rule and life
 * cycle under the directory selected, that names a DF made before it (linkPath, "also valid for DFs"). linkPath is M,
 * dfName and pinStatusTemplateDO are F; "the settings of the source file for fileDescriptor, ... pinStatusTemplateDO ...
 * shall be applied for creating the file ... and the fileDescriptor from the Fcp shall be ignored": the link shows the
 * named DF's file descriptor (TCA test case 8.2.3.40), PIN status template and files (8.2.3.9; core/src/fs.c). The MF
 * and an ADF are neither made links nor named by one: an ADF is reached by its name. Made, it is the directory selected,
 * as any DF is ("In case a DF/ADF is created it shall be automatically selected").
 */
static outcome generic_df_link(urdos_install *install, const urdos_install_fcp *fcp, plan *p)
{
    urdos_install_files *files = files_of(install);
    urdos_file_info target;
    urdos_node named;
    urdos_node made = URDOS_NODE_NONE;
    urdos_node first;
    outcome result;

    if (p->kind != TEMPLATE_DF || HAS(fcp, FCP_PIN_STATUS_TEMPLATE_DO)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
        return ENDED;
    }
    if (urdos_fs_mf(install->fs) == URDOS_NODE_NONE) {
        (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        return ENDED;
    }
    if (files->directory == URDOS_NODE_NONE) {
        /* Beneath a directory that was not made. */
        files->lost = true;
        return NOT_MADE;
    }
    named = resolve(install, fcp->link, fcp->link_len);
    if (named == URDOS_NODE_NONE || !urdos_fs_info(install->fs, named, &target) || target.kind != URDOS_FILE_DF) {
        (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        return ENDED;
    }
    p->parent = urdos_fs_children_of(install->fs, files->directory);
    if (!plan_common(install, fcp, p)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        return ENDED;
    }
    p->shareable = (target.flags & URDOS_FILE_SHAREABLE) != 0u;
    first = files->first_directory;
    result = make(install, p, fcp, named, &made);
    if (result == MADE) {
        files->directory = made;
        /*
         * No PIN context: the link's PINs are the named DF's ("the settings of the source file for ...
         * pinStatusTemplateDO ... shall be applied"), so the PE-PINCodes after the element is for the first DF or ADF of
         * its own it made (clause 8.5.1), as tools/upp2prov.py reads it.
         */
        files->first_directory = first;
    }
    return result;
}

/* A file of the profile's own, from its Fcp alone. */
static outcome generic_make(urdos_install *install)
{
    urdos_install_files *files = files_of(install);
    const urdos_install_fcp *fcp = &files->fcp;
    plan p;
    urdos_node made = URDOS_NODE_NONE;
    urdos_node link = URDOS_NODE_NONE;
    urdos_node mf = urdos_fs_mf(install->fs);
    uint8_t descriptor;
    bool linked = HAS(fcp, FCP_LINK_PATH) && fcp->link_len != 0u;
    outcome result;

    memset(&p, 0, sizeof(p));
    /* "M" for every file in the table of clause 8.3.5. */
    if (!HAS(fcp, FCP_FILE_DESCRIPTOR) || !HAS(fcp, FCP_FILE_ID) || !HAS(fcp, FCP_SECURITY_ATTRIBUTES_REFERENCED)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        return ENDED;
    }
    descriptor = fcp->descriptor[0];
    p.fid = fcp->fid;
    p.shareable = (descriptor & DESCRIPTOR_SHAREABLE) != 0u;
    p.lcs = URDOS_LCS_ACTIVATED;
    if ((descriptor & (DESCRIPTOR_TYPE_MASK | DESCRIPTOR_STRUCTURE_MASK)) == DESCRIPTOR_DIRECTORY) {
        bool is_mf = fcp->fid == URDOS_FID_MF;

        p.kind = is_mf ? TEMPLATE_MF : (HAS(fcp, FCP_DF_NAME) ? TEMPLATE_ADF : TEMPLATE_DF);
        if (HAS(fcp, FCP_EF_FILE_SIZE) || HAS(fcp, FCP_SHORT_EFID) || HAS(fcp, FCP_PROPRIETARY_EFINFO) || fcp->descriptor_len != 2u ||
            (is_mf && HAS(fcp, FCP_DF_NAME))) {
            (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
            return ENDED;
        }
        if (linked) {
            return generic_df_link(install, fcp, &p);
        }
        /* The MF is the first file; an application stands under it, wherever the profile is at the moment. */
        if (is_mf != (mf == URDOS_NODE_NONE) || !HAS(fcp, FCP_PIN_STATUS_TEMPLATE_DO)) {
            (void)urdos_pkg_give_up(install, is_mf != (mf == URDOS_NODE_NONE) ? URDOS_PE_INVALID_REQUEST_FORMAT : URDOS_PE_BAD_VALUES);
            return ENDED;
        }
        /* Beneath a DF link is beneath the DF it names (urdos_fs_children_of): the link has no children of its own. */
        p.parent = (p.kind == TEMPLATE_ADF) ? mf : urdos_fs_children_of(install->fs, files->directory);
        if (p.kind == TEMPLATE_DF && files->directory == URDOS_NODE_NONE) {
            /* Beneath a directory that was not made. */
            files->lost = true;
            return NOT_MADE;
        }
        if (!plan_common(install, fcp, &p)) {
            (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            return ENDED;
        }
        result = make(install, &p, fcp, URDOS_NODE_NONE, &made);
        if (result != MADE) {
            return result;
        }
        if (p.kind == TEMPLATE_ADF && !remember_application(install, fcp->fid, made)) {
            (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            return ENDED;
        }
        /*
         * An application made here is the NAA the elements after its file system belong to (TCA v3.4.1 clause 8.4.1:
         * "provided subsequent to the PEs describing its file system (i.e., PEs containing USIM, ISIM, SSIM or CSIM
         * files, PE-GenericFileManagement and PE-PINCodes)"), a USIM or an ISIM by its name (TS 101 220 v19 Annex E),
         * as a template's is: found by TCA v3.4 test case 8.2.3.1, whose AKA parameters follow a USIM made here.
         */
        if (p.kind == TEMPLATE_ADF) {
            urdos_naa naa = urdos_naa_of(install->fs, made);

            files->application = made;
            files->application_element = (naa == URDOS_NAA_USIM) ? URDOS_SAIP_ELEMENT_USIM
                                         : (naa == URDOS_NAA_ISIM) ? URDOS_SAIP_ELEMENT_ISIM : install->element;
        }
        /* "In case a DF/ADF is created it shall be automatically selected. No EF shall be selected in this case." */
        files->directory = made;
        return MADE;
    }
    if (HAS(fcp, FCP_DF_NAME) || HAS(fcp, FCP_PIN_STATUS_TEMPLATE_DO)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
        return ENDED;
    }
    if (mf == URDOS_NODE_NONE) {
        (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        return ENDED;
    }
    if (files->directory == URDOS_NODE_NONE) {
        files->lost = true;
        files->file = URDOS_NODE_NONE;
        return NOT_MADE;
    }
    p.parent = urdos_fs_children_of(install->fs, files->directory);
    if (linked) {
        urdos_file_info target;

        /*
         * "the settings of the source file for fileDescriptor, efFileSize, pinStatusTemplateDO and proprietaryEFInfo
         * shall be applied" (the note of clause 8.3.5's table), and the Fcp's fileDescriptor "shall be ignored". A
         * link's proprietaryEFInfo is ignored the same way: the table marks it F, operators' packages carry it on
         * links (special file information, an empty one), and nothing of it is applied. efFileSize stays refused.
         */
        if (HAS(fcp, FCP_EF_FILE_SIZE)) {
            (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
            return ENDED;
        }
        link = resolve(install, fcp->link, fcp->link_len);
        if (link == URDOS_NODE_NONE || !urdos_fs_info(install->fs, link, &target) || !urdos_fs_is_ef(target.kind)) {
            (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            return ENDED;
        }
        p.kind = (target.kind == URDOS_FILE_EF_TRANSPARENT)
                     ? TEMPLATE_TRANSPARENT
                     : ((target.kind == URDOS_FILE_EF_BER_TLV) ? TEMPLATE_BER_TLV
                                                              : ((target.kind == URDOS_FILE_EF_LINEAR_FIXED) ? TEMPLATE_LINEAR_FIXED : TEMPLATE_CYCLIC));
    } else if ((descriptor & (DESCRIPTOR_TYPE_MASK | DESCRIPTOR_STRUCTURE_MASK)) == DESCRIPTOR_BER_TLV) {
        if (!URDOS_HAS_BER_TLV) {
            return lacking_feature(install);
        }
        if (fcp->descriptor_len != 2u) {
            (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            return ENDED;
        }
        p.kind = TEMPLATE_BER_TLV;
        /* The reserved file size; with a maximum file size it may be absent. */
        p.size = HAS(fcp, FCP_EF_FILE_SIZE) ? fcp->size : 0u;
    } else {
        uint8_t structure = (uint8_t)(descriptor & (DESCRIPTOR_TYPE_MASK | DESCRIPTOR_STRUCTURE_MASK));

        if (structure == DESCRIPTOR_TRANSPARENT && fcp->descriptor_len == 2u) {
            p.kind = TEMPLATE_TRANSPARENT;
        } else if ((structure == DESCRIPTOR_LINEAR_FIXED || structure == DESCRIPTOR_CYCLIC) && fcp->descriptor_len == 4u) {
            p.kind = (structure == DESCRIPTOR_LINEAR_FIXED) ? TEMPLATE_LINEAR_FIXED : TEMPLATE_CYCLIC;
            p.record_length = (uint16_t)(((uint16_t)fcp->descriptor[2] << 8) | fcp->descriptor[3]);
        } else {
            (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            return ENDED;
        }
        if (!HAS(fcp, FCP_EF_FILE_SIZE)) {
            (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            return ENDED;
        }
        p.size = fcp->size;
    }
    if (!plan_common(install, fcp, &p)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        return ENDED;
    }
    /* "For files created by using GenericFileManagement, SFI is calculated from FID" when the profile says nothing. */
    p.sfi_mode = URDOS_SFI_FROM_FID;
    if (HAS(fcp, FCP_SHORT_EFID) && !plan_sfi(fcp, &p)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        return ENDED;
    }
    if (HAS(fcp, FCP_PROPRIETARY_EFINFO) && !linked) {
        if (p.kind != TEMPLATE_BER_TLV &&
            (((fcp->proprietary_seen >> PROPRIETARY_MAXIMUM_FILE_SIZE) & 1u) != 0u || ((fcp->proprietary_seen >> PROPRIETARY_FILE_DETAILS) & 1u) != 0u)) {
            (void)urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
            return ENDED;
        }
        if (p.kind == TEMPLATE_BER_TLV && !linked && !plan_ber(fcp, &p)) {
            (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
            return ENDED;
        }
        plan_proprietary(fcp, &p);
    }
    if (!linked && plan_lacks_size(&p)) {
        (void)urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        return ENDED;
    }
    return make(install, &p, fcp, link, &made);
}

urdos_der_verdict urdos_pkg_generic_event(urdos_install *install, const urdos_der_event *event)
{
    urdos_install_files *files = files_of(install);

    if (files->in_fcp) {
        if (event->kind == URDOS_DER_LEAVE) {
            if (files->in_proprietary) {
                files->in_proprietary = false;
                return URDOS_DER_GO;
            }
            files->in_fcp = false;
            return (generic_make(install) == ENDED) ? URDOS_DER_STOP : URDOS_DER_GO;
        }
        return fcp_member_event(install, event);
    }
    if (event->kind == URDOS_DER_LEAVE) {
        return URDOS_DER_GO;
    }
    if (event->depth == 2u) {
        /* fileManagementCMD is the one member behind the header. */
        if (event->tag != URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 1u) || install->any_member) {
            return urdos_pkg_give_up(install, (event->tag == URDOS_DER_TAG(URDOS_DER_CONTEXT_CONSTRUCTED, 1u)) ? URDOS_PE_INVALID_REQUEST_FORMAT
                                                                                                               : URDOS_PE_INVALID_PARAMETER);
        }
        install->any_member = true;
        return URDOS_DER_GO;
    }
    if (event->depth == 3u) {
        /* One FileManagement: a SEQUENCE of operations. */
        if (event->tag != URDOS_DER_TAG(URDOS_DER_UNIVERSAL_CONSTRUCTED, URDOS_DER_SEQUENCE)) {
            return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
        }
        return URDOS_DER_GO;
    }
    switch ((int)event->tag) {
    case MANAGEMENT_FILE_PATH_TAG: {
        urdos_node node;
        urdos_file_info info;

        if (event->kind != URDOS_DER_VALUE) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        /* "Selects an already existing DF or ADF"; no EF is selected then. */
        node = resolve(install, event->data, (uint8_t)event->size);
        if (event->size > URDOS_INSTALL_PATH_MAX || node == URDOS_NODE_NONE || !urdos_fs_info(install->fs, node, &info) ||
            !urdos_fs_is_directory(info.kind)) {
            return urdos_pkg_give_up(install, URDOS_PE_BAD_VALUES);
        }
        files->directory = node;
        files->file = URDOS_NODE_NONE;
        files->lost = false;
        files->pointer = 0;
        return URDOS_DER_GO;
    }
    case MANAGEMENT_CREATE_FCP_TAG:
        fcp_begins(install);
        return URDOS_DER_GO;
    case MANAGEMENT_FILL_FILE_OFFSET_TAG:
        return offset(install, event);
    case MANAGEMENT_FILL_FILE_CONTENT_TAG:
        return content(install, event);
    default:
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_PARAMETER);
    }
}

urdos_der_verdict urdos_pkg_generic_ends(urdos_install *install)
{
    urdos_install_files *files = files_of(install);

    /* The list of operations has at least one entry in the module; an element without the list is none. */
    if (!install->any_member) {
        return urdos_pkg_give_up(install, URDOS_PE_INVALID_REQUEST_FORMAT);
    }
    if (files->first_directory != URDOS_NODE_NONE) {
        files->pin_context = files->first_directory;
        install->secrets.codes_for_context = false;
    }
    return URDOS_DER_GO;
}
