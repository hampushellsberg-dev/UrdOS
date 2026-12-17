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
 * UrdOS: CREATE FILE, DELETE FILE and RESIZE FILE. TS 102 222 v17.1 clauses 6.3, 6.4 and 6.10. The
 * file system's part is core/src/fs.c; here the commands: their data fields (Tables 3, 4, 4a, 8,
 * 16a, 17, 18) whole, their access conditions, and what becomes of every selection a file held.
 */
#include <string.h>

#include "internal.h"
#include "urdos/aka.h"
#include "urdos/bertlv.h"
#include "urdos/rfm.h"

/* The data objects of Tables 3, 4 and 17, and of the proprietary templates, Tables 4a and 18. */
#define TAG_FCP 0x62u
#define TAG_FILE_SIZE 0x80u
#define TAG_TOTAL_FILE_SIZE 0x81u
#define TAG_DESCRIPTOR 0x82u
#define TAG_FILE_ID 0x83u
#define TAG_DF_NAME 0x84u
#define TAG_PROPRIETARY_PRIMITIVE 0x85u
#define TAG_SFI 0x88u
#define TAG_LCSI 0x8Au
#define TAG_SECURITY_REFERENCED 0x8Bu
#define TAG_SECURITY_COMPACT 0x8Cu
#define TAG_SECURITY_EXPANDED 0xABu
#define TAG_PROPRIETARY 0xA5u
#define TAG_PIN_STATUS 0xC6u
#define A5_SPECIAL 0xC0u
#define A5_FILLING 0xC1u
#define A5_REPEAT 0xC2u
#define A5_MAXIMUM 0x86u
#define A5_DETAILS 0x84u
/* TS 102 221 v18.4 clause 11.1.1.4.10: the PS_DO, a usage qualifier, a key reference. */
#define PS_DO 0x90u
#define USAGE_QUALIFIER 0x95u
#define KEY_REFERENCE 0x83u

/* Table 11.5 of TS 102 221 v18.4: the file descriptor byte, b7 shareable, then type and structure. */
#define FDB_SHAREABLE 0x40u
#define FDB_DF 0x38u
#define FDB_TRANSPARENT 0x01u
#define FDB_LINEAR_FIXED 0x02u
#define FDB_CYCLIC 0x06u
#define FDB_BER_TLV 0x39u

/* Table 16a: the modes of RESIZE FILE for a BER-TLV EF. */
#define P1_MODE_0 0x00u
#define P1_MODE_1 0x01u

/* One BER-TLV of the data field: a single-octet tag, a length of one octet or '81' and one (TS 101 220 v19 clause 7.1.2). */
typedef struct {
    uint8_t tag;
    /* The tag's first octet: its class in b8 b7 (ITU-T X.690 (02/2021) clause 8.1.2.2); the tag itself for one of one octet. */
    uint8_t first;
    uint16_t len;
    const uint8_t *value;
} tlv;

static bool next_tlv(const uint8_t *data, uint16_t len, uint16_t *at, tlv *out)
{
    uint16_t n;
    uint16_t value_at;

    if ((unsigned)(len - *at) < 2u) {
        return false;
    }
    out->tag = data[*at];
    out->first = out->tag;
    n = data[*at + 1u];
    value_at = (uint16_t)(*at + 2u);
    if (n == 0x81u) {
        if ((unsigned)(len - *at) < 3u || data[*at + 2u] < 0x80u) {
            return false;
        }
        n = data[*at + 2u];
        value_at = (uint16_t)(*at + 3u);
    } else if (n > 0x7Fu) {
        return false;
    }
    if (n > (unsigned)(len - value_at)) {
        return false;
    }
    out->len = n;
    out->value = &data[value_at];
    *at = (uint16_t)(value_at + n);
    return true;
}

/*
 * One BER-TLV after the proprietary object (clause 6.2: "Tag '85' or Tag 'A5' may be appended by other TLVs described in
 * the present document or by any ISO/IEC or application dependent optional TLV object"): its tag, its length as next_tlv
 * reads it. The tag field is ISO/IEC 8825-1's (TS 101 220 v19 clause 7.1, Table 7.1; ITU-T X.690 (02/2021) clause
 * 8.1.2.4: a leading octet with b5 to b1 set, then octets with b8 set until the last, bits 7 to 1 of the first of them not
 * all zero), of three octets at most on this card. out->tag is the tag's last octet: for a tag of more than one octet it
 * has b8 clear, which no tag of Tables 3, 4 and 17 has, so such an object is never taken for one of theirs.
 */
static bool next_object(const uint8_t *data, uint16_t len, uint16_t *at, tlv *out)
{
    uint16_t start = *at;
    uint16_t tag_end = (uint16_t)(start + 1u);

    if ((unsigned)(len - start) < 2u) {
        return false;
    }
    if ((data[start] & 0x1Fu) == 0x1Fu) {
        if ((data[tag_end] & 0x7Fu) == 0u) {
            return false;
        }
        while (tag_end < start + 2u && (data[tag_end] & 0x80u) != 0u) {
            tag_end++;
        }
        if (tag_end >= len || (data[tag_end] & 0x80u) != 0u) {
            return false;
        }
        tag_end++;
    }
    /* The length and the value as for a tag of one octet, read from the tag's last octet on. */
    *at = (uint16_t)(tag_end - 1u);
    if (!next_tlv(data, len, at, out)) {
        *at = start;
        return false;
    }
    out->first = data[start];
    return true;
}

/* Is the tag one of those the command's table defines (an object that may come once, and in its place)? */
static bool in_table(const uint8_t *tags, size_t count, uint8_t tag)
{
    size_t i;

    for (i = 0u; i < count; i++) {
        if (tags[i] == tag) {
            return true;
        }
    }
    return false;
}

/* An unsigned size of one to four octets, most significant first. */
static bool size_of(const tlv *t, uint32_t *size)
{
    uint16_t i;

    if (t->len == 0u || t->len > 4u) {
        return false;
    }
    *size = 0u;
    for (i = 0u; i < t->len; i++) {
        *size = (*size << 8) | t->value[i];
    }
    return true;
}

/* The FCP template that is the whole data field: its value. */
static urdos_sw fcp_of(const urdos_command *cmd, const uint8_t **value, uint16_t *len)
{
    uint16_t at = 0u;
    tlv t;

    if (cmd->data_len == 0u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (!next_tlv(cmd->data, cmd->data_len, &at, &t) || t.tag != TAG_FCP || at != cmd->data_len) {
        /* "incorrect length field" when the template does not fill the data field exactly, else not the template asked for. */
        return (cmd->data_len > 0u && cmd->data[0] == TAG_FCP) ? URDOS_SW_WRONG_LENGTH : URDOS_SW_INCORRECT_DATA;
    }
    *value = t.value;
    *len = t.len;
    return URDOS_SW_OK;
}

/*
 * What a proprietary template 'A5' gives (Tables 4a and 18); its private objects (b8 b7 of the tag's first octet set, a tag of
 * one to three octets: 'C3', 'DF 21', 'FF 81 01') are skipped. Row A136: TS 102 222 v17.1 clause 6.2, "All TLVs described in
 * the present document are BER-TLVs", and clause 6.3.2.2.2, "Additional private TLV objects (bits b7 and b8 of the first
 * byte of the tag set to '1') may be present after the TLV objects defined in this clause".
 */
typedef struct {
    bool special_seen;
    uint8_t special;
    const uint8_t *pattern;
    uint16_t pattern_len;
    bool repeat;
    bool maximum_seen;
    uint32_t maximum;
    bool details_seen;
} proprietary;

static urdos_sw read_proprietary(const tlv *a5, proprietary *p)
{
    uint16_t at = 0u;
    tlv t;

    memset(p, 0, sizeof(*p));
    while (at < a5->len) {
        if (!next_object(a5->value, a5->len, &at, &t)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        /* A tag of more than one octet: none of Tables 4a and 18; private, skipped, or refused. */
        if (t.first != t.tag) {
            if ((t.first & 0xC0u) != 0xC0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            continue;
        }
        if (t.tag == A5_SPECIAL) {
            /* Table 5: b8 the update activity, b7 readable and updatable when deactivated; any other bit RFU. */
            if (p->special_seen || t.len != 1u || (t.value[0] & 0x3Fu) != 0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            p->special_seen = true;
            p->special = t.value[0];
        } else if (t.tag == A5_FILLING || t.tag == A5_REPEAT) {
            /* Note 1: 'C1' and 'C2' not both; a filling pattern has W > 0 octets. */
            if (p->pattern != NULL || t.len == 0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            p->pattern = t.value;
            p->pattern_len = t.len;
            p->repeat = t.tag == A5_REPEAT;
        } else if (t.tag == A5_MAXIMUM) {
            /* "The terminal shall not send the TLV with length field '00'": the card refuses it (Note of clause 6.3.2.2.2). */
            if (p->maximum_seen || !size_of(&t, &p->maximum) || p->maximum == 0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            p->maximum_seen = true;
        } else if (t.tag == A5_DETAILS) {
            /* File Details '01', "as defined for the BER TLV structured EFs in ETSI TS 102 221". */
            if (p->details_seen || t.len != 1u || t.value[0] != 0x01u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            p->details_seen = true;
        } else if ((t.tag & 0xC0u) != 0xC0u) {
            /* Only private objects (b8 and b7 of the tag set) may follow the defined ones. */
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    return URDOS_SW_OK;
}

/* New octets of an EF from `from` to `to`: 'FF', or the filling pattern, or the repeat pattern, per record of `record` octets. */
static bool fill_new(urdos_fs *fs, urdos_node ef, uint32_t from, uint32_t to, uint16_t record, const proprietary *p)
{
    uint8_t chunk[32];
    uint32_t at;

    if (p->pattern == NULL) {
        /* The file system writes 'FF' into every octet it gives a file. */
        return true;
    }
    for (at = from; at < to;) {
        uint32_t unit_start = (record != 0u) ? at - ((at - 0u) % record) : from;
        uint32_t offset = at - unit_start;
        uint32_t unit_end = (record != 0u) ? unit_start + record : to;
        uint32_t n = 0u;

        if (unit_end > to) {
            unit_end = to;
        }
        while (n < sizeof(chunk) && at + n < unit_end) {
            uint32_t k = offset + n;

            if (p->repeat) {
                chunk[n] = p->pattern[k % p->pattern_len];
            } else {
                /* The first W-1 octets from the pattern, the rest its last octet (Table 4a, 'C1'). */
                chunk[n] = (k + 1u < p->pattern_len) ? p->pattern[k] : p->pattern[p->pattern_len - 1u];
            }
            n++;
        }
        if (!urdos_fs_write(fs, ef, at, chunk, n)) {
            return false;
        }
        at += n;
    }
    return true;
}

/* A file system error as the status word of Tables 6, 9 and 19. */
static urdos_sw from_fs(urdos_fs_error error)
{
    switch (error) {
    case URDOS_FS_OK:
        return URDOS_SW_OK;
    case URDOS_FS_ERR_FULL:
        return URDOS_SW_NOT_ENOUGH_MEMORY;
    case URDOS_FS_ERR_DUPLICATE_FID:
        return URDOS_SW_FILE_ID_EXISTS;
    case URDOS_FS_ERR_DUPLICATE_NAME:
        return URDOS_SW_DF_NAME_EXISTS;
    case URDOS_FS_ERR_LINK:
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    case URDOS_FS_ERR_STORAGE:
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    default:
        /* A parameter outside what clause 8 allows, an SFI twice, a parent that cannot take the file. */
        return URDOS_SW_INCORRECT_DATA;
    }
}

/* ---- CREATE FILE, clause 6.3 ---- */

/*
 * Compact security attributes (TS 102 221 v18.4 clauses 9.2.5 and 11.1.1.4.7.1): one or more sets of an AM byte and
 * "a SC byte present for each bit set to '1' in the AM byte except for b8", which end exactly with the value.
 */
static bool compact_well_formed(const uint8_t *value, uint16_t len)
{
    uint16_t at = 0u;

    if (len == 0u) {
        return false;
    }
    while (at < len) {
        uint8_t am = value[at++];
        uint8_t conditions = 0u;
        uint8_t bit;

        for (bit = 0x40u; bit != 0u; bit = (uint8_t)(bit >> 1)) {
            if ((am & bit) != 0u) {
                conditions++;
            }
        }
        if (conditions == 0u || conditions > len - at) {
            return false;
        }
        at = (uint16_t)(at + conditions);
    }
    return true;
}

/*
 * Expanded security attributes (clause 9.2.6, Table 9.0a): access rules, each one AM_DO ('80' to '8F') followed by one
 * or more SC_DOs, as an EF.ARR record holds them (clause 9.2.7); every object a whole TLV of the value.
 */
static bool expanded_well_formed(const uint8_t *value, uint16_t len)
{
    uint16_t at = 0u;
    bool any_rule = false;

    while (at < len) {
        tlv am;
        unsigned conditions = 0u;

        if (!next_tlv(value, len, &at, &am) || (am.tag & 0xF0u) != 0x80u) {
            return false;
        }
        while (at < len && (value[at] & 0xF0u) != 0x80u) {
            tlv sc;

            if (!next_tlv(value, len, &at, &sc)) {
                return false;
            }
            conditions++;
        }
        if (conditions == 0u) {
            return false;
        }
        any_rule = true;
    }
    return any_rule;
}

/* Table 11.7b of TS 102 221 v18.4: what a file may be created in. */
static bool lcsi_for_creation(uint8_t lcsi)
{
    /* The creation and initialization states, and the operational state activated or deactivated ('05' '07', '04' '06'). */
    return lcsi == 0x01u || lcsi == 0x03u || (lcsi & 0xFCu) == 0x04u;
}

/* The PIN Status Template DO (TS 102 221 v18.4 clause 11.1.1.4.10): its key references, each perhaps after a usage qualifier. */
static urdos_sw read_pin_status(const tlv *c6, uint8_t *refs, uint8_t *count)
{
    uint16_t at = 0u;
    tlv t;
    bool qualifier = false;

    *count = 0u;
    if (!next_tlv(c6->value, c6->len, &at, &t) || t.tag != PS_DO || t.len == 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    while (at < c6->len) {
        if (!next_tlv(c6->value, c6->len, &at, &t)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (t.tag == USAGE_QUALIFIER && t.len == 1u && !qualifier) {
            qualifier = true;
        } else if (t.tag == KEY_REFERENCE && t.len == 1u && *count < URDOS_PIN_REFS_MAX) {
            refs[(*count)++] = t.value[0];
            qualifier = false;
        } else {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    return qualifier ? URDOS_SW_INCORRECT_DATA : URDOS_SW_OK;
}

/* Tag '88' of Table 4 (clause 6.3.2.2.2): no value, no SFI; one octet, the SFI in b8 to b4 and b3 to b1 '000'. */
static urdos_sw read_sfi(const tlv *t, urdos_file_spec *spec)
{
    if (t->len > 1u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (t->len == 0u) {
        spec->sfi_mode = URDOS_SFI_NONE;
        return URDOS_SW_OK;
    }
    if ((t->value[0] & 0x07u) != 0u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    spec->sfi_mode = URDOS_SFI_EXPLICIT;
    spec->sfi = (uint8_t)(t->value[0] >> 3);
    return URDOS_SW_OK;
}

urdos_sw urdos_cmd_create_file(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_file_spec spec;
    proprietary prop;
    uint8_t name[URDOS_DF_NAME_MAX];
    uint8_t refs[URDOS_PIN_REFS_MAX];
    uint8_t ref_count = 0u;
    const uint8_t *fcp;
    uint16_t fcp_len;
    uint16_t at = 0u;
    uint8_t fdb;
    uint32_t size = 0u;
    bool directory;
    bool ber;
    urdos_node made;
    urdos_sw sw;
    tlv t;
    tlv own = { 0u, 0u, 0u, NULL };

    (void)resp;
    if (cmd->p1 != 0u || cmd->p2 != 0u) {
        return URDOS_SW_WRONG_P1P2;
    }
    sw = fcp_of(cmd, &fcp, &fcp_len);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (!urdos_card_has_files(card)) {
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    memset(&spec, 0, sizeof(spec));
    memset(&prop, 0, sizeof(prop));
    spec.parent = card->sel.df;
    spec.link = URDOS_NODE_NONE;
    spec.sfi_mode = URDOS_SFI_FROM_FID;
    /* Clause 6.2: the mandatory objects in the order of the table; '82' first. */
    if (!next_tlv(fcp, fcp_len, &at, &t) || t.tag != TAG_DESCRIPTOR || (t.len != 2u && t.len != 4u)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    fdb = t.value[0];
    spec.shareable = (fdb & FDB_SHAREABLE) != 0u;
    switch (fdb & (uint8_t)~FDB_SHAREABLE) {
    case FDB_DF:
        spec.kind = URDOS_FILE_DF;
        break;
    case FDB_TRANSPARENT:
        spec.kind = URDOS_FILE_EF_TRANSPARENT;
        break;
    case FDB_LINEAR_FIXED:
        spec.kind = URDOS_FILE_EF_LINEAR_FIXED;
        break;
    case FDB_CYCLIC:
        spec.kind = URDOS_FILE_EF_CYCLIC;
        break;
    case FDB_BER_TLV:
        spec.kind = URDOS_FILE_EF_BER_TLV;
        break;
    default:
        /* b8 set, an internal EF, or a structure Table 11.5 does not have. */
        return URDOS_SW_INCORRECT_DATA;
    }
    directory = spec.kind == URDOS_FILE_DF;
    ber = spec.kind == URDOS_FILE_EF_BER_TLV;
    /* The record length, on two octets, for a record EF only (Note 1 of Table 4); the data coding byte is not read. */
    if ((spec.kind == URDOS_FILE_EF_LINEAR_FIXED || spec.kind == URDOS_FILE_EF_CYCLIC) != (t.len == 4u)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (t.len == 4u) {
        spec.record_length = (uint16_t)(((uint16_t)t.value[2] << 8) | t.value[3]);
    }
    if (!next_tlv(fcp, fcp_len, &at, &t) || t.tag != TAG_FILE_ID || t.len != 2u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    spec.fid = (uint16_t)(((uint16_t)t.value[0] << 8) | t.value[1]);
    if (!next_tlv(fcp, fcp_len, &at, &t)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    /* '84' only for an ADF (Note of Table 3): a DF with a name is an application; it carries no identifier of its own. */
    if (t.tag == TAG_DF_NAME) {
        if (!directory || t.len == 0u || t.len > URDOS_DF_NAME_MAX) {
            return URDOS_SW_INCORRECT_DATA;
        }
        memcpy(name, t.value, t.len);
        spec.kind = URDOS_FILE_ADF;
        spec.df_name = name;
        spec.df_name_len = (uint8_t)t.len;
        spec.fid = 0u;
        if (!next_tlv(fcp, fcp_len, &at, &t)) {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    if (t.tag != TAG_LCSI || t.len != 1u || !lcsi_for_creation(t.value[0])) {
        return URDOS_SW_INCORRECT_DATA;
    }
    spec.lcs = t.value[0];
    /*
     * "Exactly one of the tags shall be present" (Tables 3 and 4): compact '8C', expanded 'AB' or referenced '8B' (clause
     * 6.3.2.2.1). A file keeps '8B' in its node and the other two as its own object (urdos/fs.h URDOS_OBJECT_SECURITY),
     * which the FCP shows as given and the access rules evaluate (urdos_fs_own_rule). '8B' is the EF.ARR's file
     * identifier and record number; the form with security environments is C3's (TS 102 221 v18.4 clause 9.2.7).
     */
    if (!next_tlv(fcp, fcp_len, &at, &t)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (t.tag == TAG_SECURITY_REFERENCED) {
        /*
         * Table 9.0c: '03', File ID and record number; or '02' + n x '02', File ID and n pairs of SE ID
         * and record number (C3): the pairs as given, what fs.c refuses of them refused here ('6A 80').
         */
        if (t.len == 3u) {
            if (t.value[2] == 0u) {
                return URDOS_SW_INCORRECT_DATA;
            }
            spec.arr_record = t.value[2];
        } else if (t.len >= 4u && (t.len & 1u) == 0u && (t.len - 2u) / 2u <= URDOS_ARR_SE_PAIRS_MAX) {
            uint8_t k;

            spec.arr_se_count = (uint8_t)((t.len - 2u) / 2u);
            for (k = 0u; k < spec.arr_se_count; k++) {
                spec.arr_se_id[k] = t.value[2u + 2u * k];
                spec.arr_se_record[k] = t.value[3u + 2u * k];
            }
            spec.arr_record = spec.arr_se_record[0];
        } else {
            return URDOS_SW_INCORRECT_DATA;
        }
        spec.arr_fid = (uint16_t)(((uint16_t)t.value[0] << 8) | t.value[1]);
    } else if ((t.tag == TAG_SECURITY_COMPACT && compact_well_formed(t.value, t.len)) ||
               (t.tag == TAG_SECURITY_EXPANDED && expanded_well_formed(t.value, t.len))) {
        if (t.len > URDOS_OWN_RULE_MAX) {
            return URDOS_SW_INCORRECT_DATA;
        }
        own.tag = t.tag;
        own.len = t.len;
        own.value = t.value;
    } else {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (!next_tlv(fcp, fcp_len, &at, &t)) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (directory) {
        /* '81': the memory for the DF's content, which a card of dynamic allocation ignores (clause 6.3.2.2.1). */
        if (t.tag != TAG_TOTAL_FILE_SIZE || t.len < 2u || !size_of(&t, &size)) {
            return URDOS_SW_INCORRECT_DATA;
        }
        if (!next_tlv(fcp, fcp_len, &at, &t) || t.tag != TAG_PIN_STATUS) {
            return URDOS_SW_INCORRECT_DATA;
        }
        sw = read_pin_status(&t, refs, &ref_count);
        if (sw != URDOS_SW_OK) {
            return sw;
        }
        spec.pin_refs = refs;
        spec.pin_ref_count = ref_count;
    } else {
        if (t.tag != TAG_FILE_SIZE || !size_of(&t, &size)) {
            return URDOS_SW_INCORRECT_DATA;
        }
    }
    /*
     * Clause 6.2: after the mandatory objects the table's optional '88' (an EF's, right after '80'), then one of '85'
     * or 'A5', which "may be appended by other TLVs described in the present document or by any ISO/IEC or application
     * dependent optional TLV object". After it an object of the table that has not come is taken ('88'); one that has,
     * or '84' ("Tag '84' shall only be present for an ADF", in its place), is refused; any other well-formed object is
     * skipped (row A137; register UX-51). Without '85' or 'A5' nothing else follows the table's objects.
     */
    {
        static const uint8_t df_tags[] = { TAG_DESCRIPTOR, TAG_FILE_ID, TAG_DF_NAME, TAG_LCSI, TAG_SECURITY_REFERENCED,
                                           TAG_SECURITY_COMPACT, TAG_SECURITY_EXPANDED, TAG_TOTAL_FILE_SIZE, TAG_PIN_STATUS,
                                           TAG_PROPRIETARY_PRIMITIVE, TAG_PROPRIETARY };
        static const uint8_t ef_tags[] = { TAG_DESCRIPTOR, TAG_FILE_ID, TAG_DF_NAME, TAG_LCSI, TAG_SECURITY_REFERENCED,
                                           TAG_SECURITY_COMPACT, TAG_SECURITY_EXPANDED, TAG_FILE_SIZE, TAG_SFI,
                                           TAG_PROPRIETARY_PRIMITIVE, TAG_PROPRIETARY };
        bool sfi_seen = false;
        bool proprietary_seen = false;

        while (at < fcp_len) {
            if (!next_object(fcp, fcp_len, &at, &t)) {
                return URDOS_SW_INCORRECT_DATA;
            }
            if (t.tag == TAG_SFI && !directory && !sfi_seen) {
                sw = read_sfi(&t, &spec);
                if (sw != URDOS_SW_OK) {
                    return sw;
                }
                sfi_seen = true;
            } else if ((t.tag == TAG_PROPRIETARY || t.tag == TAG_PROPRIETARY_PRIMITIVE) && !proprietary_seen) {
                proprietary_seen = true;
                if (t.tag == TAG_PROPRIETARY) {
                    sw = read_proprietary(&t, &prop);
                    if (sw != URDOS_SW_OK) {
                        return sw;
                    }
                }
            } else if (!proprietary_seen ||
                       in_table(directory ? df_tags : ef_tags, directory ? sizeof(df_tags) : sizeof(ef_tags), t.tag)) {
                return URDOS_SW_INCORRECT_DATA;
            }
        }
    }
    /* Table 4a: 'C1' and 'C2' not for a BER-TLV EF; '86' and '84' only for one, '84' mandatory there. */
    if ((ber && (prop.pattern != NULL || !prop.details_seen)) || (!ber && (prop.maximum_seen || prop.details_seen)) ||
        (directory && (prop.pattern != NULL || prop.special_seen))) {
        return URDOS_SW_INCORRECT_DATA;
    }
    spec.special = prop.special;
    if (spec.kind == URDOS_FILE_EF_TRANSPARENT) {
        spec.size = size;
    } else if (spec.kind == URDOS_FILE_EF_LINEAR_FIXED || spec.kind == URDOS_FILE_EF_CYCLIC) {
        /* "the record length multiplied by the number of records": a whole number of them, at least one. */
        if (spec.record_length == 0u || size == 0u || size % spec.record_length != 0u || size / spec.record_length > URDOS_RECORDS_MAX) {
            return URDOS_SW_INCORRECT_DATA;
        }
        spec.record_count = (uint8_t)(size / spec.record_length);
    } else if (ber) {
        spec.size = size;
        spec.max_size = prop.maximum_seen ? prop.maximum : 0u;
    }
    /*
     * Over Remote File Management no ADF is made: the UICC's instance reaches "no ADF" and
     * an ADF's instance the DFs and EFs under its ADF (TS 102 226 v19 clauses 7.2 and 7.3).
     */
    if (card->rfm != NULL && spec.kind == URDOS_FILE_ADF) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* "The access condition for the CREATE FILE function of the current directory shall be fulfilled." */
    sw = urdos_access_check(card, card->sel.df, directory || spec.kind == URDOS_FILE_ADF ? URDOS_ACCESS_CREATE_DF : URDOS_ACCESS_CREATE_EF);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* Clause 8.3 of TS 102 221 v18.4 whole, not only among siblings: '6A 89', "file ID already exists" (Table 6). */
    if (spec.kind != URDOS_FILE_ADF && urdos_fs_fid_collides(card->fs, spec.parent, spec.fid)) {
        return URDOS_SW_FILE_ID_EXISTS;
    }
    sw = from_fs(urdos_fs_create(card->fs, &spec, &made));
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (own.value != NULL) {
        urdos_object_info attributes;
        urdos_fs_error error;

        attributes.kind = URDOS_OBJECT_SECURITY;
        attributes.variant = own.tag;
        attributes.options = 0u;
        attributes.owner = made;
        attributes.size = own.len;
        error = urdos_fs_object_create(card->fs, &attributes, own.value);
        if (error != URDOS_FS_OK) {
            /* "The memory space allocated shall be reserved for the created file": without its rule no file stays. */
            (void)urdos_fs_delete(card->fs, made);
            return (error == URDOS_FS_ERR_FULL) ? URDOS_SW_NOT_ENOUGH_MEMORY : URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        {
            uint8_t rule[URDOS_OWN_RULE_MAX];
            size_t rule_len = 0u;

            /* A compact rule rewritten in the expanded form has to fit where the access rules read it (urdos_fs_own_rule). */
            if (!urdos_fs_own_rule(card->fs, made, rule, sizeof(rule), &rule_len)) {
                (void)urdos_fs_delete(card->fs, made);
                return URDOS_SW_INCORRECT_DATA;
            }
        }
    }
    if (!ber && !directory && spec.kind != URDOS_FILE_ADF) {
        urdos_file_info info;

        if (!urdos_fs_info(card->fs, made, &info) ||
            !fill_new(card->fs, made, 0u, info.size, (spec.kind == URDOS_FILE_EF_TRANSPARENT) ? 0u : spec.record_length, &prop)) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    /* After a DF the current directory is the new one; after an EF the EF is current and the directory unchanged. */
    urdos_tag_pointer_clear(&card->sel);
    if (directory || spec.kind == URDOS_FILE_ADF) {
        card->sel.df = made;
        card->sel.ef = URDOS_NODE_NONE;
        if (spec.kind == URDOS_FILE_ADF) {
            card->sel.adf = made;
        }
        card->sel.record = 0u;
    } else {
        card->sel.ef = made;
        /* Linear fixed: no record pointer; cyclic: on the last created record. */
        card->sel.record = (spec.kind == URDOS_FILE_EF_CYCLIC) ? spec.record_count : 0u;
    }
    return URDOS_SW_OK;
}

/* ---- what a file held: the selections, the verification states ---- */

/* A selection that names a node of a deleted tree: its EF gone, its directory the tree's parent, its application gone with it. */
static void clear_selection(urdos_selection *sel, const urdos_fs *fs, urdos_node root, urdos_node parent, bool application)
{
    if (sel->ef != URDOS_NODE_NONE && urdos_fs_in_tree(fs, sel->ef, root)) {
        sel->ef = URDOS_NODE_NONE;
        sel->record = 0u;
        urdos_tag_pointer_clear(sel);
    }
    if (sel->df != URDOS_NODE_NONE && urdos_fs_in_tree(fs, sel->df, root)) {
        /* MINE: another channel in the tree finds itself in the parent, the MF after an application. */
        sel->df = application ? urdos_fs_mf(fs) : parent;
        sel->ef = URDOS_NODE_NONE;
        sel->record = 0u;
        urdos_tag_pointer_clear(sel);
    }
    if (sel->adf != URDOS_NODE_NONE && urdos_fs_in_tree(fs, sel->adf, root)) {
        sel->adf = URDOS_NODE_NONE;
        sel->application_initialized = false;
    }
}

/*
 * Is a node of the tree current on another channel, and not shareable? Then another application may not
 * delete it (clause 6.4.1). A shareable DF or ADF is deleted "including all EFs ... whatever shareable
 * status they have" (NOTE 2): for a shareable target only an ADF of the tree that another channel has as
 * its application refuses (row A141; register UX-51); the channels in its tree are cleared as for a
 * shareable file (clear_selection). A shareable EF is its own tree, so the rule is clause 6.4.1's for it.
 */
static bool held_elsewhere(const urdos_card *card, urdos_node root)
{
    urdos_file_info target;
    bool shareable = urdos_fs_info(card->fs, root, &target) && (target.flags & URDOS_FILE_SHAREABLE) != 0u;
    uint8_t n;

    for (n = 0u; n < URDOS_CHANNELS_MAX; n++) {
        const urdos_selection *other = &card->channels[n];
        urdos_node held[3];
        unsigned i;

        if (n == card->channel || (card->channels_open & (1ul << n)) == 0u) {
            continue;
        }
        held[0] = other->ef;
        held[1] = other->df;
        held[2] = other->adf;
        for (i = 0u; i < 3u; i++) {
            urdos_file_info info;

            if (held[i] != URDOS_NODE_NONE && urdos_fs_in_tree(card->fs, held[i], root) && urdos_fs_info(card->fs, held[i], &info) &&
                (((info.flags & URDOS_FILE_SHAREABLE) == 0u && !shareable) || (i == 2u))) {
                /* An ADF current on another channel is never deleted (clause 6.4.1), shareable or not. */
                return true;
            }
        }
    }
    return false;
}

/* ---- DELETE FILE, clause 6.4 ---- */

/* The file a command names by its identifier under the current directory; '7FFF' is the current application's ADF. */
static urdos_node named(const urdos_card *card, uint16_t fid)
{
    if (fid == URDOS_FID_CURRENT_ADF) {
        return card->sel.adf;
    }
    return urdos_fs_child(card->fs, card->sel.df, fid);
}

urdos_sw urdos_cmd_delete_file(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_file_info info;
    urdos_node target;
    urdos_node parent;
    urdos_pin pin;
    bool application;
    urdos_sw sw;
    uint8_t n;

    (void)resp;
    if (cmd->p1 != 0u || cmd->p2 != 0u) {
        return URDOS_SW_WRONG_P1P2;
    }
    /* Table 8: the file identifier, two octets. */
    if (cmd->data_len != 2u) {
        return URDOS_SW_WRONG_LENGTH;
    }
    if (!urdos_card_has_files(card)) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    target = named(card, (uint16_t)(((uint16_t)cmd->data[0] << 8) | cmd->data[1]));
    if (target == URDOS_NODE_NONE || !urdos_fs_info(card->fs, target, &info) || info.kind == URDOS_FILE_MF) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    application = info.kind == URDOS_FILE_ADF;
    parent = info.parent;
    /* TS 102 222 v17.1 clause 6.7.1: in a terminated DF's subtree "files ... are no longer accessible for any commands"; the DF itself may go. */
    if (urdos_fs_terminated_above(card->fs, target)) {
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    /* Over Remote File Management no ADF is deleted: an instance reaches the DFs and EFs of its trees. */
    if (card->rfm != NULL && application) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    /* "DELETE FILE" of the EF, or "DELETE FILE (self)" of the DF; "DELETE FILE (child)" shall not be used and grants nothing. */
    sw = urdos_access_check(card, target, URDOS_ACCESS_DELETE);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* What another channel holds alone, a link or a mapping from outside the tree: not deleted (choices 230, 231). */
    if (held_elsewhere(card, target) || urdos_fs_linked_into(card->fs, target) || urdos_aka_maps_into(card->fs, target)) {
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    /* A PIN of the tree is not verified any more: the slot may be another PIN's next. */
    for (pin = 0u; pin < card->fs->pin_count; pin++) {
        urdos_pin_info p;

        if (urdos_fs_pin_info(card->fs, pin, &p) && urdos_fs_in_tree(card->fs, p.context, target)) {
            urdos_pin_set_verified(card, pin, false);
        }
    }
    /* Every selection that names the tree is cleared while its nodes are still there to be recognised. */
    clear_selection(&card->sel, card->fs, target, parent, application);
    for (n = 0u; n < URDOS_CHANNELS_MAX; n++) {
        clear_selection(&card->channels[n], card->fs, target, parent, application);
    }
    if (card->rfm != NULL) {
        clear_selection(card->rfm->terminal, card->fs, target, parent, application);
        clear_selection(card->rfm->slot, card->fs, target, parent, application);
    }
    sw = from_fs(urdos_fs_delete(card->fs, target));
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* This channel: after an EF the directory stays and no EF is selected; after a DF its parent; after an ADF the MF. */
    if (application) {
        card->sel.df = urdos_fs_mf(card->fs);
        card->sel.adf = URDOS_NODE_NONE;
    } else if (urdos_fs_is_directory(info.kind)) {
        card->sel.df = parent;
    }
    card->sel.ef = URDOS_NODE_NONE;
    card->sel.record = 0u;
    urdos_tag_pointer_clear(&card->sel);
    return URDOS_SW_OK;
}

/* ---- RESIZE FILE, clause 6.10 ---- */

/*
 * The record pointer and tag pointer of every selection of a resized EF, as clause 6.10.1 has them: under any of its
 * names, the file and every link to its content (TCA v3.4.1 clause 8.3.5: size and content are the linked file's).
 */
static void after_resize(urdos_card *card, urdos_node ef, uint8_t records, bool objects_deleted)
{
    urdos_selection *all[URDOS_CHANNELS_MAX + 3u];
    urdos_node content = urdos_fs_content_owner(card->fs, ef);
    uint8_t count = URDOS_CHANNELS_MAX + 1u;
    uint8_t n;

    for (n = 0u; n < URDOS_CHANNELS_MAX; n++) {
        all[n] = &card->channels[n];
    }
    all[URDOS_CHANNELS_MAX] = &card->sel;
    /* And what a Remote File Management session gives back to the terminal at its end. */
    if (card->rfm != NULL) {
        all[count++] = card->rfm->terminal;
        all[count++] = card->rfm->slot;
    }
    for (n = 0u; n < count; n++) {
        if (all[n]->ef == URDOS_NODE_NONE || urdos_fs_content_owner(card->fs, all[n]->ef) != content) {
            continue;
        }
        if (all[n]->record > records) {
            all[n]->record = 0u;
        }
        if (objects_deleted) {
            urdos_tag_pointer_clear(all[n]);
        }
    }
}

/* A BER-TLV EF: the reserved size, the maximum size, and the objects deleted in mode 0 when the maximum is below their use. */
static urdos_sw resize_ber(urdos_card *card, urdos_node ef, const urdos_file_info *info, bool reserved_seen, uint32_t reserved,
                           const proprietary *prop, uint8_t mode, bool *objects_deleted)
{
    uint32_t live = urdos_bertlv_writers(card, ef, true);
    uint32_t new_reserved = reserved_seen ? reserved : info->reserved;
    uint32_t new_maximum = prop->maximum_seen ? prop->maximum : info->max_size;
    uint32_t used = 0u;
    uint32_t end = 0u;
    uint32_t body;

    if (!reserved_seen && !prop->maximum_seen) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (new_maximum != 0u && new_maximum < new_reserved) {
        return URDOS_SW_INCORRECT_DATA;
    }
    if (urdos_bertlv_sweep(card->fs, ef, live, 0u) != URDOS_BERTLV_OK ||
        urdos_bertlv_usage(card->fs, ef, live, &used, &end) != URDOS_BERTLV_OK) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    /* With a maximum the body is the maximum; without one the reserved size, never below what the objects take. */
    body = (new_maximum != 0u) ? new_maximum : ((new_reserved > end) ? new_reserved : end);
    if (end > body) {
        /* "depending on the mode chosen the command is rejected or all objects in the file are deleted" (Table 16a). */
        if (mode == P1_MODE_1 || !prop->maximum_seen) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        if (!urdos_bertlv_clear(card->fs, ef)) {
            return URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
        *objects_deleted = true;
    }
    return from_fs(urdos_fs_resize_ber(card->fs, ef, body, new_reserved, new_maximum != 0u));
}

urdos_sw urdos_cmd_resize_file(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_file_info info;
    proprietary prop;
    const uint8_t *fcp;
    uint16_t fcp_len;
    uint16_t at = 0u;
    urdos_node target;
    uint32_t size = 0u;
    bool size_seen = false;
    bool total_seen = false;
    bool objects_deleted = false;
    uint32_t old_size;
    urdos_sw sw;
    tlv t;

    (void)resp;
    if (cmd->p2 != 0u || (cmd->p1 != P1_MODE_0 && cmd->p1 != P1_MODE_1)) {
        return URDOS_SW_WRONG_P1P2;
    }
    sw = fcp_of(cmd, &fcp, &fcp_len);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (!urdos_card_has_files(card)) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    memset(&prop, 0, sizeof(prop));
    /* Table 17: '83' first, then '80', '81', '85' or 'A5', each at most once, in that order (and what clause 6.2 lets follow). */
    if (!next_tlv(fcp, fcp_len, &at, &t) || t.tag != TAG_FILE_ID || t.len != 2u) {
        return URDOS_SW_INCORRECT_DATA;
    }
    {
        uint16_t fid = (uint16_t)(((uint16_t)t.value[0] << 8) | t.value[1]);

        target = (fid == URDOS_FID_MF) ? urdos_fs_mf(card->fs) : named(card, fid);
    }
    /*
     * Clause 6.2 as in CREATE FILE: after '85' or 'A5' an object of Table 17 that has not come ('80', '81')
     * is taken, one that has is refused ("There is at most one occurrence of the following Tags"), any
     * other well-formed object skipped (row A137; register UX-51). Before it '80' and '81' in that order.
     */
    {
        static const uint8_t tags[] = { TAG_FILE_ID, TAG_FILE_SIZE, TAG_TOTAL_FILE_SIZE, TAG_PROPRIETARY_PRIMITIVE, TAG_PROPRIETARY };
        bool proprietary_seen = false;

        while (at < fcp_len) {
            if (!next_object(fcp, fcp_len, &at, &t)) {
                return URDOS_SW_INCORRECT_DATA;
            }
            if (t.tag == TAG_FILE_SIZE && !size_seen && (proprietary_seen || !total_seen)) {
                if (!size_of(&t, &size)) {
                    return URDOS_SW_INCORRECT_DATA;
                }
                size_seen = true;
            } else if (t.tag == TAG_TOTAL_FILE_SIZE && !total_seen) {
                /* Its value is not read: no file of this card takes '81'. */
                total_seen = true;
            } else if ((t.tag == TAG_PROPRIETARY || t.tag == TAG_PROPRIETARY_PRIMITIVE) && !proprietary_seen) {
                proprietary_seen = true;
                if (t.tag == TAG_PROPRIETARY) {
                    sw = read_proprietary(&t, &prop);
                    if (sw != URDOS_SW_OK) {
                        return sw;
                    }
                }
            } else if (!proprietary_seen || in_table(tags, sizeof(tags), t.tag)) {
                return URDOS_SW_INCORRECT_DATA;
            }
        }
    }
    if (target == URDOS_NODE_NONE || !urdos_fs_info(card->fs, target, &info)) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    /* A terminated file, or one in a terminated DF's subtree, takes no RESIZE FILE (TS 102 222 v17.1 clauses 6.7.1, 6.8.1). */
    if (urdos_fs_terminated(card->fs, target)) {
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    /* The access condition of the file to be resized: its rule names 'D4' in an AM_DO '84'. */
    sw = urdos_access_check_ins(card, target, URDOS_INS_RESIZE_FILE);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* A card of dynamic allocation: "If not allowed, the error status SW1/SW2='6985'" for the MF, a DF or an ADF. */
    if (urdos_fs_is_directory(info.kind)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    if (info.kind == URDOS_FILE_EF_CYCLIC) {
        return URDOS_SW_INCOMPATIBLE_FILE_STRUCTURE;
    }
    /* "For other file types, P1 shall be set to '00'"; '81' only for a directory; 'C1', 'C2' not for a BER-TLV EF. */
    if ((info.kind != URDOS_FILE_EF_BER_TLV && cmd->p1 != P1_MODE_0) || total_seen) {
        return (total_seen) ? URDOS_SW_INCORRECT_DATA : URDOS_SW_WRONG_P1P2;
    }
    if (urdos_exclusive_elsewhere(card, target)) {
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    old_size = info.size;
    if (info.kind == URDOS_FILE_EF_BER_TLV) {
        if (prop.pattern != NULL || prop.special_seen || prop.details_seen) {
            return URDOS_SW_INCORRECT_DATA;
        }
        sw = resize_ber(card, target, &info, size_seen, size, &prop, cmd->p1, &objects_deleted);
    } else {
        if (!size_seen || prop.maximum_seen || prop.special_seen || prop.details_seen) {
            return URDOS_SW_INCORRECT_DATA;
        }
        sw = from_fs(urdos_fs_resize(card->fs, target, size));
        /* The new octets 'FF' or the pattern; when the file shrinks the pattern is ignored (Note 1 of Table 18). */
        if (sw == URDOS_SW_OK && size > old_size &&
            !fill_new(card->fs, target, old_size, size, (info.kind == URDOS_FILE_EF_LINEAR_FIXED) ? info.record_length : 0u, &prop)) {
            sw = URDOS_SW_EXEC_MEMORY_PROBLEM;
        }
    }
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (!urdos_fs_info(card->fs, target, &info)) {
        return URDOS_SW_EXEC_MEMORY_PROBLEM;
    }
    after_resize(card, target, info.record_count, objects_deleted);
    /* "In case of successful execution of the command, the EF or directory on which the command was applied is selected." */
    if (card->sel.ef != target) {
        urdos_tag_pointer_clear(&card->sel);
        card->sel.record = 0u;
    }
    card->sel.df = info.parent;
    card->sel.ef = target;
    return URDOS_SW_OK;
}
