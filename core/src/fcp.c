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

/* UrdOS: the FCP template of a file, generated from the file. TS 102 221 v18.4 clause 11.1.1.3 and 11.1.1.4. */
#include <string.h>

#include "admin.h"
#include "internal.h"
#include "urdos/bertlv.h"

/*
 * The template is built in place behind its tag and a length of one octet, or two ('81' LL) past 127 (clause
 * 11.1.1.3.0: "Length of FCP template 1 or 2"), so it is at most 253 octets of a response of 256. The longest the
 * file system asks for without own security attributes, an ADF with a 16-byte name, eight key references and its
 * proprietary information, has 87; a file's own expanded attributes add their length, and one that does not fit is a
 * fault and no FCP is returned.
 */
#define TEMPLATE_MAX 253u
#define TEMPLATE_AT 3u

/* Clause 11.1.1.4.6.2: a power consumption '01' to '3C' mA, and 'FF' for "no reference frequency is indicated". */
#define URDOS_FCP_POWER_MIN 0x01u
#define URDOS_FCP_POWER_MAX 0x3Cu
#define URDOS_FCP_NO_FREQUENCY 0xFFu
/*
 * Clause 11.1.1.4.6.3: "If this TLV object is not present or the value is 'FF', no
 * minimum application clock frequency is indicated". No application of this card needs
 * a clock above the least the terminal gives (no figure is measured on the board yet).
 */
#define URDOS_FCP_MIN_CLOCK 0xFFu
/* '80', '81', '82', '83', '87' and '8A' of a directory: 3 + 5 + 3 + 6 + 3 + 3 octets at most. */
#define URDOS_FCP_PROPRIETARY_MAX 32u

typedef struct {
    uint8_t *buf;
    uint16_t len;
    uint16_t cap;
    bool overflow;
} out_t;

static void put(out_t *o, uint8_t byte)
{
    if (o->len >= o->cap) {
        o->overflow = true;
        return;
    }
    o->buf[o->len++] = byte;
}

static void put_n(out_t *o, const uint8_t *value, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        put(o, value[i]);
    }
}

static void put_tlv(out_t *o, uint8_t tag, const uint8_t *value, uint8_t len)
{
    put(o, tag);
    put(o, len);
    put_n(o, value, len);
}

/* File descriptor, clause 11.1.1.4.3 and Table 11.5. The data coding byte is '21'. */
static void file_descriptor(out_t *o, const urdos_file_info *info)
{
    uint8_t value[5];
    uint8_t len = 2u;
    uint8_t descriptor = ((info->flags & URDOS_FILE_SHAREABLE) != 0u) ? 0x40u : 0x00u;

    switch ((urdos_file_kind)info->kind) {
    case URDOS_FILE_EF_TRANSPARENT:
        descriptor |= 0x01u;
        break;
    case URDOS_FILE_EF_LINEAR_FIXED:
        descriptor |= 0x02u;
        break;
    case URDOS_FILE_EF_CYCLIC:
        descriptor |= 0x06u;
        break;
    case URDOS_FILE_EF_BER_TLV:
        descriptor |= 0x39u;
        break;
    default:
        descriptor |= 0x38u; /* DF or ADF */
        break;
    }
    value[0] = descriptor;
    value[1] = 0x21u;
    if (info->kind == URDOS_FILE_EF_LINEAR_FIXED || info->kind == URDOS_FILE_EF_CYCLIC) {
        value[2] = (uint8_t)(info->record_length >> 8);
        value[3] = (uint8_t)(info->record_length & 0xFFu);
        value[4] = info->record_count;
        len = 5u;
    }
    put_tlv(o, 0x82u, value, len);
}

/* A size of clauses 11.1.1.4.1, 11.1.1.4.2 and 11.1.1.4.6.4 to .7: "X, X >= 2" octets, the most significant first. */
static void put_size(out_t *o, uint8_t tag, uint32_t value)
{
    uint8_t octets[4];
    uint8_t n = (value > 0xFFFFFFu) ? 4u : ((value > 0xFFFFu) ? 3u : 2u);
    uint8_t i;

    for (i = 0u; i < n; i++) {
        octets[i] = (uint8_t)((value >> (8u * (n - 1u - i))) & 0xFFu);
    }
    put_tlv(o, tag, octets, n);
}

/*
 * PIN status template DO, clauses 9.5.2 and 11.1.1.4.10: the PS_DO bit map, then one key reference each, the universal
 * PIN's after its usage qualifier ('95' is "mandatory for the universal PIN", Table 9.6), the others without one ("it
 * shall always be verified if enabled").
 */
static void pin_status(out_t *o, const urdos_card *card, urdos_node directory)
{
    uint8_t refs[URDOS_PIN_REFS_MAX];
    size_t count = urdos_fs_pin_refs(card->fs, directory, refs);
    uint8_t enabled = 0u;
    size_t qualified = 0u;
    size_t i;

    for (i = 0u; i < count; i++) {
        urdos_pin_info pin;
        urdos_pin index = urdos_fs_pin_find(card->fs, URDOS_SECRET_PIN, refs[i], directory);

        /* Bit b8 stands for the first key reference, b7 for the next, and so on. */
        if (index != URDOS_PIN_NONE && urdos_fs_pin_info(card->fs, index, &pin) && (pin.flags & URDOS_PIN_ENABLED) != 0u) {
            enabled |= (uint8_t)(0x80u >> i);
        }
    }
    for (i = 0u; i < count; i++) {
        qualified += (refs[i] == URDOS_KEY_REF_UNIVERSAL_PIN) ? 1u : 0u;
    }
    put(o, 0xC6u);
    put(o, (uint8_t)(3u + 3u * count + 3u * qualified));
    put(o, 0x90u);
    put(o, 0x01u);
    put(o, enabled);
    for (i = 0u; i < count; i++) {
        if (refs[i] == URDOS_KEY_REF_UNIVERSAL_PIN) {
            put(o, 0x95u);
            put(o, 0x01u);
            put(o, urdos_se_usage_qualifier(card, directory));
        }
        put(o, 0x83u);
        put(o, 0x01u);
        put(o, refs[i]);
    }
}

/*
 * Security attributes (clause 11.1.1.4.7), exactly one form (Tables 11.3 and 11.4, C4 and C1): a file's own, compact
 * '8C' or expanded 'AB', as CREATE FILE gave them; else referenced to expanded format (clause 11.1.1.4.7.3), EF.ARR and
 * record number.
 */
static void security_attributes(out_t *o, const urdos_card *card, urdos_node node, const urdos_file_info *info)
{
    uint8_t value[URDOS_OBJECT_SIZE_MAX];
    urdos_object_info attributes;
    urdos_object object = urdos_fs_object_find(card->fs, URDOS_OBJECT_SECURITY, node);

    if (object != URDOS_OBJECT_NONE && urdos_fs_object_info(card->fs, object, &attributes) &&
        urdos_fs_object_read(card->fs, object, value, attributes.size)) {
        put(o, attributes.variant);
        if (attributes.size > 0x7Fu) {
            put(o, 0x81u); /* TS 101 220 v19 clause 7.1.2: a length above 127 on two octets */
        }
        put(o, (uint8_t)attributes.size);
        put_n(o, value, attributes.size);
        return;
    }
    /* Or EF.ARR and the SE ID and record pairs (clause 9.2.7, Table 9.0c), in their order. */
    value[0] = (uint8_t)(info->arr_fid >> 8);
    value[1] = (uint8_t)(info->arr_fid & 0xFFu);
    if (info->arr_se_count == 0u) {
        value[2] = info->arr_record;
        put_tlv(o, 0x8Bu, value, 3u);
    } else {
        uint8_t i;
        uint8_t pairs = (info->arr_se_count > URDOS_ARR_SE_PAIRS_MAX) ? URDOS_ARR_SE_PAIRS_MAX : info->arr_se_count;

        for (i = 0u; i < pairs; i++) {
            value[2u + 2u * i] = info->arr_se_id[i];
            value[3u + 2u * i] = info->arr_se_record[i];
        }
        put_tlv(o, 0x8Bu, value, (uint8_t)(2u + 2u * pairs));
    }
}

/*
 * The application power consumption of an ADF (clause 11.1.1.4.6.2): measured at the lowest supply voltage class the
 * card supports, coded as the ATR's class indication (Table 6.1), the most the card draws in a session (EF UMPC's own
 * figure, clause 13.6), "averaged over 1 ms ... at the maximum clock frequency supported by the UICC" since no reference
 * frequency is given ('FF'). Nothing for a figure outside '01' to '3C'.
 */
static bool application_power(const urdos_features *features, uint8_t value[3])
{
    uint8_t classes = features->voltage_classes;
    uint8_t lowest = ((classes & URDOS_VOLTAGE_CLASS_C) != 0u)   ? URDOS_VOLTAGE_CLASS_C
                     : ((classes & URDOS_VOLTAGE_CLASS_B) != 0u) ? URDOS_VOLTAGE_CLASS_B
                                                                 : URDOS_VOLTAGE_CLASS_A;

    if (features->max_power_ma < URDOS_FCP_POWER_MIN || features->max_power_ma > URDOS_FCP_POWER_MAX || classes == 0u) {
        return false;
    }
    value[0] = lowest;
    value[1] = features->max_power_ma;
    value[2] = URDOS_FCP_NO_FREQUENCY;
    return true;
}

/*
 * Proprietary information of a directory, clause 11.1.1.4.6, the objects in the order of its table, each by its
 * condition: '80' UICC characteristics (C1, the MF's, mandatory); '81' application power consumption and '82' minimum
 * application clock frequency (C2, C3: an ADF's, optional); '83' amount of available memory (C4: optional for an ADF,
 * a DF or the MF); '87' supported system commands (C7: mandatory for the MF, optional for any other DF); '8A' test
 * configuration state (C9: the MF's, optional; Annex N). Not written, each by its condition: '84' to '86' (C5, C6:
 * BER-TLV EFs only); '88' (C8: only "if the UICC supports specific UICC environmental conditions", which this card does
 * not claim); '89' (C9: it "indicates ... that the usage of a Platform to Platform CAT APDU secure channel is
 * requested", which this card does not request: no TS 102 484 secure channel); '8B' (C9: Table 11.7a2 defines no
 * criterion type, its three IDs reserved and RFU). tests/test_fcp_objects.c enumerates the twelve rows.
 */
static bool directory_proprietary(out_t *o, const urdos_card *card, const urdos_file_info *info)
{
    uint8_t inner_buf[URDOS_FCP_PROPRIETARY_MAX];
    out_t inner = { inner_buf, 0u, (uint16_t)sizeof(inner_buf), false };
    uint8_t value[3];

    if (info->kind == URDOS_FILE_MF) {
        value[0] = urdos_features_uicc_characteristics(card->features);
        put_tlv(&inner, 0x80u, value, 1u);
    }
    if (info->kind == URDOS_FILE_ADF) {
        if (application_power(card->features, value)) {
            put_tlv(&inner, 0x81u, value, 3u);
        }
        /*
         * 'FF' is said by leaving the object out (clause 11.1.1.4.6.3: "not present or the value is
         * 'FF'"), since TS 31.122 v18.6 8.2.3 CR1 (page 36) holds a present value to '1E' or less.
         */
        if (URDOS_FCP_MIN_CLOCK != URDOS_FCP_NO_FREQUENCY) {
            value[0] = URDOS_FCP_MIN_CLOCK;
            put_tlv(&inner, 0x82u, value, 1u);
        }
    }
    /* "Amount of memory which is available for DF or EF creation under the selected DF (and ADFs under the MF)". */
    put_size(&inner, 0x83u, urdos_fs_room(card->fs));
    value[0] = card->features->terminal_capability ? 0x01u : 0x00u;
    put_tlv(&inner, 0x87u, value, 1u);
    /*
     * '89', "Platform to Platform CAT Secured APDU" (TS 102 221 v18.4 clause 11.1.1.4.6.10, page
     * 96; C9, the MF only, page 92), after '87' and before '8A' as the table orders them, when the
     * card requests the CAT channel of TS 102 484 v11.2 clause 9.2: "A UICC shall indicate that it
     * requires a Platform to Platform CAT APDU secure channel in the MF file control parameters".
     */
    if (info->kind == URDOS_FILE_MF && urdos_sc484_cat_requested(card)) {
        value[0] = 0x01u;
        put_tlv(&inner, 0x89u, value, 1u);
    }
    if (info->kind == URDOS_FILE_MF) {
        value[0] = urdos_test_config_state(card);
        put_tlv(&inner, 0x8Au, value, 1u);
    }
    if (inner.overflow || inner.len > sizeof(inner_buf)) {
        return false;
    }
    put_tlv(o, 0xA5u, inner_buf, (uint8_t)inner.len);
    return true;
}

uint16_t urdos_fcp_build(const urdos_card *card, urdos_node node, uint8_t *out)
{
    urdos_file_info info;
    out_t o = { &out[TEMPLATE_AT], 0u, (uint16_t)TEMPLATE_MAX, false };
    uint8_t value[URDOS_DF_NAME_MAX];
    uint32_t used = 0u;

    if (!urdos_fs_info(card->fs, node, &info)) {
        return 0u;
    }
    /* A BER-TLV EF: the octets of its objects, those other channels are still writing included (clause 11.3.2.1, "allocated"). */
    if (info.kind == URDOS_FILE_EF_BER_TLV &&
        urdos_bertlv_usage(card->fs, node, urdos_bertlv_writers(card, node, true), &used, NULL) != URDOS_BERTLV_OK) {
        return 0u;
    }

    /* The order of the data objects is that of Tables 11.3 and 11.4. */
    file_descriptor(&o, &info);
    if (info.kind != URDOS_FILE_ADF) {
        /* Table 11.3, C1: for an ADF the file identifier is optional, and an ADF has none of its own. */
        value[0] = (uint8_t)(info.fid >> 8);
        value[1] = (uint8_t)(info.fid & 0xFFu);
        put_tlv(&o, 0x83u, value, 2u);
    }
    if (info.kind == URDOS_FILE_ADF) {
        size_t name_len = urdos_fs_df_name(card->fs, node, value);

        if (name_len == 0u) {
            return 0u;
        }
        put_tlv(&o, 0x84u, value, (uint8_t)name_len);
    }
    if (urdos_fs_is_directory(info.kind)) {
        if (!directory_proprietary(&o, card, &info)) {
            return 0u;
        }
    }
    if (info.kind == URDOS_FILE_EF_BER_TLV) {
        /*
         * Clause 11.1.1.4.6.0, C4 to C6: for a BER-TLV EF the amount of available memory, the file
         * details and the reserved file size are mandatory, the maximum file size there when it is
         * set. Free is what the next object may take, its tag and length included (11.1.1.4.6.4).
         */
        uint8_t proprietary[4u * 6u]; /* four data objects of six octets at most */
        out_t inner = { proprietary, 0u, (uint16_t)sizeof(proprietary), false };

        put_size(&inner, 0x83u, info.size - used);
        value[0] = 0x01u; /* "DER coding only is supported" */
        put_tlv(&inner, 0x84u, value, 1u);
        put_size(&inner, 0x85u, info.reserved);
        if (info.max_size != 0u) {
            put_size(&inner, 0x86u, info.max_size);
        }
        if (inner.overflow || inner.len > sizeof(proprietary)) {
            return 0u;
        }
        put_tlv(&o, 0xA5u, proprietary, (uint8_t)inner.len);
    }
    put_tlv(&o, 0x8Au, &info.lcs, 1u);
    security_attributes(&o, card, node, &info);

    if (urdos_fs_is_directory(info.kind)) {
        pin_status(&o, card, node);
    } else {
        uint8_t sfi = urdos_fs_sfi(&info);

        if (info.kind == URDOS_FILE_EF_BER_TLV) {
            /* Clause 11.1.1.4.1: "the memory used by the allocated data objects". */
            put_size(&o, 0x80u, used);
        } else {
            value[0] = (uint8_t)(info.size >> 8);
            value[1] = (uint8_t)(info.size & 0xFFu);
            put_tlv(&o, 0x80u, value, 2u);
        }
        /*
         * Clause 11.1.1.4.2, Table 11.4 after '80': "the allocated memory for the content and the structural information";
         * for a BER-TLV EF the reserved body counts whole, used or not (RQ11_0109). urdos_fs_total_size says which octets.
         */
        put_size(&o, 0x81u, urdos_fs_total_size(card->fs, node));
        /*
         * Clause 11.1.1.4.8. Without the data object the terminal takes the five low bits of the
         * identifier as SFI, so it is left out only when that is the SFI of the file.
         */
        if (sfi == 0u) {
            put_tlv(&o, 0x88u, value, 0u);
        } else if (info.sfi_mode == URDOS_SFI_EXPLICIT) {
            value[0] = (uint8_t)(sfi << 3);
            put_tlv(&o, 0x88u, value, 1u);
        }
    }

    if (urdos_fs_is_directory(info.kind)) {
        /* Table 11.3, last: the total file size of a directory, optional (clause 11.1.1.4.2). */
        put_size(&o, 0x81u, urdos_fs_total_size(card->fs, node));
    }

    if (o.overflow) {
        return 0u;
    }
    /* Clause 11.1.1.3.0: tag '62', the length on one octet up to 127 and on two ('81' LL) above, the template. */
    out[0] = 0x62u;
    if (o.len <= 0x7Fu) {
        out[1] = (uint8_t)o.len;
        memmove(&out[2], &out[TEMPLATE_AT], o.len);
        return (uint16_t)(o.len + 2u);
    }
    out[1] = 0x81u;
    out[2] = (uint8_t)o.len;
    return (uint16_t)(o.len + 3u);
}
