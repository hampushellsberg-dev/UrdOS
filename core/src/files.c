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

/* UrdOS: what the file commands share. TS 102 221 v18.4 clauses 8.4.3 and 11.1.1.4.9. */
#include <string.h>

#include "admin.h"
#include "internal.h"
#include "urdos/atr.h"

urdos_sw urdos_target_ef(urdos_card *card, uint8_t sfi, urdos_node *ef, urdos_file_info *info)
{
    urdos_node node;

    if (!urdos_card_has_files(card)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    if (sfi != 0u) {
        /* Clause 8.4.3: an EF of the current directory, taken without a SELECT. */
        node = urdos_fs_child_by_sfi(card->fs, card->sel.df, sfi);
        if (node == URDOS_NODE_NONE) {
            return URDOS_SW_FILE_NOT_FOUND;
        }
        /*
         * TS 102 222 v17.1 clauses 6.7.1 and 6.8.1: a terminated EF, or one in a terminated DF's subtree, takes no command
         * but SELECT and DELETE FILE: '69 00'. Asked before the SFI makes it current, which would be a selection.
         */
        if (urdos_fs_terminated(card->fs, node)) {
            return URDOS_SW_NOT_ALLOWED_NO_INFO;
        }
        /* Clause 8.8: selected this way too, a file another channel holds alone is not for this one. */
        if (urdos_exclusive_elsewhere(card, node)) {
            return URDOS_SW_CONDITIONS_NOT_SATISFIED;
        }
        /*
         * Clause 11.3.0: a command "that modifies the current EF" aborts a data object transfer;
         * one whose SFI names the current EF leaves it as it is.
         */
        if (node != card->sel.ef) {
            urdos_tag_pointer_end(card, &card->sel);
        }
        card->sel.ef = node;
        card->sel.record = 0u;
    } else {
        node = card->sel.ef;
        if (node == URDOS_NODE_NONE) {
            return URDOS_SW_NO_EF_SELECTED;
        }
        /* "If a file in the subtree of the DF/ADF is selected by another application, all commands that make a reference to this file shall return ... '6900'." */
        if (urdos_fs_terminated(card->fs, node)) {
            return URDOS_SW_NOT_ALLOWED_NO_INFO;
        }
    }
    if (!urdos_fs_info(card->fs, node, info)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }
    *ef = node;
    return URDOS_SW_OK;
}

/* The condition a rule gives an access mode, or an instruction by its code when the mode is none. */
static urdos_sw condition(const urdos_card *card, urdos_node file, uint8_t mode, uint8_t ins)
{
    /* In a command session of Remote File Management the instance's access domain asks, not the terminal (urdos/rfm.h). */
    if (card->rfm != NULL) {
        /*
         * SGP.22 v2.7 clause 3.4.3: "It SHALL not be possible to modify either file [EF ENV-CLASSES, EF UMPC] via ES6 of a
         * Profile": any access to the MF's EF UMPC but reading it, by its access mode or by its instruction, is refused.
         */
        if (mode != URDOS_ACCESS_READ && urdos_umpc_protected(card, file)) {
            return URDOS_SW_SECURITY_NOT_SATISFIED;
        }
        return urdos_rfm_condition(card, file, mode, ins);
    }
    /* The terminal, in the security environment of its channel (TS 102 221 v18.4 clause 9.3; core/src/se.c). */
    return urdos_se_access_check(card, file, mode, ins);
}

urdos_sw urdos_access_check(const urdos_card *card, urdos_node file, uint8_t mode)
{
    return condition(card, file, mode, 0u);
}

urdos_sw urdos_access_check_ins(const urdos_card *card, urdos_node file, uint8_t ins)
{
    return condition(card, file, 0u, ins);
}

urdos_sw urdos_lifecycle_for_read(const urdos_file_info *info)
{
    /* Table 11.7b: '05' and '07' are the operational state, activated. */
    if ((info->lcs & 0xFDu) == 0x05u) {
        return URDOS_SW_OK;
    }
    if ((info->lcs & 0xFDu) == 0x04u) {
        /* Deactivated. TS 102 222 v17.1 clause 6.3.2.2.2, Table 5: b7 marks a file readable and updatable in that state. */
        return ((info->special & 0x40u) != 0u) ? URDOS_SW_OK : URDOS_SW_REFERENCED_DATA_INVALIDATED;
    }
    return URDOS_SW_CONDITIONS_NOT_SATISFIED;
}

bool urdos_umpc_protected(const urdos_card *card, urdos_node file)
{
    urdos_node umpc;

    if (!urdos_card_has_files(card)) {
        return false;
    }
    umpc = urdos_fs_child(card->fs, urdos_fs_mf(card->fs), URDOS_FID_UMPC);
    /* Under any of its names: the file, or a link to its content (urdos_fs_content_owner). */
    return umpc != URDOS_NODE_NONE && urdos_fs_content_owner(card->fs, file) == urdos_fs_content_owner(card->fs, umpc);
}

/*
 * Agreed by S: TS 102 221 v18.4 clause 11.1.22.1 (page 134): "A UICC supporting LSEs shall not indicate
 * support for the UICC suspension mechanism". On a card whose ATR offers LSIs (urdos/atr.h URDOS_ATR_LSI, set
 * by urdos_lsi_init on each LSE) EF UMPC's byte 3 b2 (Table 13.8) reads 0 whatever the file holds, and SUSPEND
 * UICC answers '69 85' (core/src/cmd_suspend.c); the file is left as it is (one image serves both kinds).
 */
void urdos_umpc_presented(const urdos_card *card, urdos_node file, uint32_t offset, uint8_t *data, size_t len)
{
    if ((card->interfaces & URDOS_ATR_LSI) != 0u && offset <= 2u && offset + len > 2u && urdos_umpc_protected(card, file)) {
        data[2u - offset] = (uint8_t)(data[2u - offset] & (uint8_t)~0x02u);
    }
}

uint8_t urdos_umpc_t_op(uint8_t profile_t_op)
{
    return (profile_t_op > URDOS_UMPC_DEFAULT_T_OP) ? profile_t_op : URDOS_UMPC_DEFAULT_T_OP;
}

urdos_fs_error urdos_umpc_make_default(urdos_fs *fs, urdos_node mf, const urdos_features *features)
{
    /* Table 13.8: READ ALW; UPDATE, DEACTIVATE and ACTIVATE ADM, and the default file system has no ADM: NEVer (clause 9.2.6). */
    static const uint8_t rule[] = { 0x80u, 0x01u, 0x01u, 0x90u, 0x00u, 0x80u, 0x01u, 0x1Au, 0x97u, 0x00u };
    uint8_t content[URDOS_UMPC_SIZE];
    urdos_object_info attributes;
    urdos_file_spec spec;
    urdos_node node = URDOS_NODE_NONE;
    urdos_fs_error error;

    memset(&spec, 0, sizeof(spec));
    spec.kind = URDOS_FILE_EF_TRANSPARENT;
    spec.shareable = true;
    spec.fid = URDOS_FID_UMPC;
    spec.parent = mf;
    spec.sfi_mode = URDOS_SFI_FROM_FID; /* "SFI: Mandatory": '08', the low bits of '2F08' */
    spec.lcs = URDOS_LCS_ACTIVATED;
    spec.size = URDOS_UMPC_SIZE;
    spec.link = URDOS_NODE_NONE;
    error = urdos_fs_create(fs, &spec, &node);
    if (error != URDOS_FS_OK) {
        return error;
    }
    attributes.kind = URDOS_OBJECT_SECURITY;
    attributes.variant = URDOS_TAG_SECURITY_EXPANDED;
    attributes.options = 0u;
    attributes.owner = node;
    attributes.size = (uint16_t)sizeof(rule);
    error = urdos_fs_object_create(fs, &attributes, rule);
    if (error != URDOS_FS_OK) {
        return error;
    }
    urdos_features_umpc(features, URDOS_UMPC_DEFAULT_T_OP, content);
    return urdos_fs_write(fs, node, 0u, content, sizeof(content)) ? URDOS_FS_OK : URDOS_FS_ERR_STORAGE;
}
