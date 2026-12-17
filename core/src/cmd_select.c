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

/* UrdOS: SELECT. TS 102 221 v18.4 clauses 8.4, 8.5 and 11.1.1. */
#include <string.h>

#include "internal.h"
#include "ara_card.h"
#include "sems_card.h"
#include "urdos/applet_rt.h"
#include "osupdate_card.h"

#define P1_BY_FILE_ID 0x00u
#define P1_CHILD_DF 0x01u
#define P1_PARENT_DF 0x03u
#define P1_BY_DF_NAME 0x04u
#define P1_PATH_FROM_MF 0x08u
#define P1_PATH_FROM_CURRENT_DF 0x09u

/* Table 11.2: b8 with b5 to b3 say what is returned. */
#define P2_RETURN_MASK 0x9Cu
#define P2_RETURN_FCP 0x04u
#define P2_RETURN_NOTHING 0x0Cu
/* b7 b6: application session control; b2 b1: which occurrence of a DF name. Both for P1 = '04' only. */
#define P2_SESSION_MASK 0x60u
#define P2_SESSION_ACTIVATE 0x00u
#define P2_SESSION_TERMINATE 0x40u
#define P2_OCCURRENCE_MASK 0x03u
#define P2_OCCURRENCE_FIRST 0x00u
#define P2_OCCURRENCE_LAST 0x01u
#define P2_OCCURRENCE_NEXT 0x02u
#define P2_OCCURRENCE_PREVIOUS 0x03u

static uint16_t fid_at(const uint8_t *data)
{
    return (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
}

/*
 * Selection by file identifier from the last selected file, clause 8.4.1, in the search order of
 * clause 11.1.1.2: the children of the current directory, its parent, the DFs beside it.
 */
static urdos_node by_file_id(const urdos_card *card, uint16_t fid)
{
    const urdos_fs *fs = card->fs;
    urdos_file_info current;
    urdos_file_info other;
    urdos_node node;

    if (fid == URDOS_FID_MF) {
        return urdos_fs_mf(fs);
    }
    if (fid == URDOS_FID_CURRENT_ADF) {
        /* Clause 8.4.1: only the ADF of the current application can be selected by identifier. */
        return card->sel.adf;
    }
    node = urdos_fs_child(fs, card->sel.df, fid);
    if (node != URDOS_NODE_NONE) {
        return node;
    }
    if (!urdos_fs_info(fs, card->sel.df, &current) || current.kind != URDOS_FILE_DF) {
        /* The MF has nothing above it, and Table 8.1 gives an ADF no neighbours. */
        return URDOS_NODE_NONE;
    }
    if (current.fid == fid) {
        return card->sel.df;
    }
    if (!urdos_fs_info(fs, current.parent, &other)) {
        return URDOS_NODE_NONE;
    }
    if (other.kind == URDOS_FILE_DF && other.fid == fid) {
        return current.parent;
    }
    node = urdos_fs_child(fs, current.parent, fid);
    if (node != URDOS_NODE_NONE && urdos_fs_info(fs, node, &other) && other.kind == URDOS_FILE_DF) {
        return node;
    }
    return URDOS_NODE_NONE;
}

/* Clause 8.4.2: a path is a chain of identifiers from father to child. */
urdos_node urdos_file_by_path(const urdos_card *card, urdos_node from, const uint8_t *data, uint16_t len, bool from_mf)
{
    const urdos_fs *fs = card->fs;
    urdos_file_info info;
    urdos_node node = from;
    uint16_t at = 0u;

    if (from_mf && fid_at(data) == URDOS_FID_CURRENT_ADF) {
        /* '7FFF' at the start of a path from the MF: the path begins at the ADF of the current application. */
        node = card->sel.adf;
        at = 2u;
    }
    for (; at < len && node != URDOS_NODE_NONE; at = (uint16_t)(at + 2u)) {
        if (!urdos_fs_info(fs, node, &info) || !urdos_fs_is_directory(info.kind)) {
            return URDOS_NODE_NONE;
        }
        node = urdos_fs_child(fs, node, fid_at(&data[at]));
    }
    return node;
}

static bool name_matches(const urdos_fs *fs, urdos_node adf, const uint8_t *data, uint16_t len)
{
    uint8_t name[URDOS_DF_NAME_MAX];
    size_t name_len = urdos_fs_df_name(fs, adf, name);

    /* Clause 8.5.1.2: the name in the command may be right truncated. */
    return name_len >= len && memcmp(name, data, len) == 0;
}

static urdos_node by_df_name(const urdos_card *card, uint8_t occurrence, const uint8_t *data, uint16_t len)
{
    const urdos_fs *fs = card->fs;
    urdos_node node;

    switch (occurrence) {
    case P2_OCCURRENCE_FIRST:
        for (node = urdos_fs_next_adf(fs, URDOS_NODE_NONE); node != URDOS_NODE_NONE; node = urdos_fs_next_adf(fs, node)) {
            if (name_matches(fs, node, data, len)) {
                return node;
            }
        }
        return URDOS_NODE_NONE;
    case P2_OCCURRENCE_LAST: {
        /*
         * "the last active application matching the partial DF name, even if it was during a previous card session"
         * (clause 8.5.1.2): the most recent of the last active ones that matches (TS 31.102 v19.5 clause 5.1.1.1: "the
         * USIM application stored as the last USIM application"), not only the last of any kind.
         */
        urdos_node last[URDOS_LAST_APPLICATIONS];
        size_t count = urdos_fs_last_applications(fs, last);
        size_t i;

        for (i = 0u; i < count; i++) {
            if (name_matches(fs, last[i], data, len)) {
                return last[i];
            }
        }
        return URDOS_NODE_NONE;
    }
    case P2_OCCURRENCE_NEXT:
        /*
         * Next and previous are counted from the active application, in the order of creation. TS 31.102 v19.5 clause
         * 5.1.1.1: "they have no meaning if an application has not been previously selected in the same session and
         * shall return an appropriate error code": none active on this channel, none found ('6A 82').
         */
        if (card->sel.adf == URDOS_NODE_NONE) {
            return URDOS_NODE_NONE;
        }
        for (node = urdos_fs_next_adf(fs, card->sel.adf); node != URDOS_NODE_NONE; node = urdos_fs_next_adf(fs, node)) {
            if (name_matches(fs, node, data, len)) {
                return node;
            }
        }
        return URDOS_NODE_NONE;
    default:
        if (card->sel.adf == URDOS_NODE_NONE) {
            return URDOS_NODE_NONE;
        }
        for (node = urdos_fs_previous_adf(fs, card->sel.adf); node != URDOS_NODE_NONE; node = urdos_fs_previous_adf(fs, node)) {
            if (name_matches(fs, node, data, len)) {
                return node;
            }
        }
        return URDOS_NODE_NONE;
    }
}

static void after_atr(urdos_card *card)
{
    card->sel.df = urdos_fs_mf(card->fs);
    card->sel.ef = URDOS_NODE_NONE;
    card->sel.adf = URDOS_NODE_NONE;
    card->sel.record = 0u;
    card->sel.application_initialized = false;
    urdos_tag_pointer_clear(&card->sel);
}

static urdos_sw select_file(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_file_info info;
    urdos_node node = URDOS_NODE_NONE;
    uint8_t returns = cmd->p2 & P2_RETURN_MASK;
    bool terminate = false;
    urdos_sw sw = URDOS_SW_OK;

    /*
     * A security domain by its AID, as GlobalPlatform selects one: P2 '00' (first or only occurrence) or '02' (next),
     * with the File Control Information of its own in answer (core/src/isdr.c). Any other name, and any other P2, is
     * the file system's.
     */
    /*
     * GP CIC v2.1 clause 5.12.2.2 (page 71): SELECT [next occurrence] answers '6A86' when no SELECT [first or only
     * occurrence] has been processed since the last card reset. Any SELECT by name of the first or only occurrence counts,
     * whatever it finds: the card remembers it until the next reset (urdos_card gp_first_selected).
     */
    if (cmd->p1 == P1_BY_DF_NAME && (cmd->p2 & P2_OCCURRENCE_MASK) == P2_OCCURRENCE_FIRST) {
        card->gp_first_selected = true;
    }
    if (cmd->p1 == P1_BY_DF_NAME && (cmd->p2 == 0x00u || cmd->p2 == 0x02u)) {
        bool domain = false;
        urdos_sw selected = urdos_isdr_select(card, cmd, resp, &domain);

        if (domain) {
            return selected;
        }
        selected = urdos_domain_select(card, cmd, resp, &domain);
        if (domain) {
            return selected;
        }
        /* The OS update application by its name (core/src/osupdate_load.c). */
        selected = urdos_osu_select(card, cmd, resp, &domain);
        if (domain) {
            return selected;
        }
        /* An access rule application of the enabled profile by its AID (core/src/ara.c, GPD_SPE_013 v1.1.0.10 clause 2). */
        selected = urdos_ara_select(card, cmd, resp, &domain);
        if (domain) {
            return selected;
        }
        /* The SEMS Application of the platform by its AID (core/src/sems.c, GP Amendment I v1.2 clause 6.3). */
        selected = urdos_sems_select(card, cmd, resp, &domain);
        if (domain) {
            return selected;
        }
    }
    /* An applet instance by its AID (GPCS v2.4 clause 11.9), after the ISD-R and the domains, before the ADFs. */
    if (cmd->p1 == P1_BY_DF_NAME) {
        bool applet = false;
        urdos_sw selected = urdos_applet_rt_select(card, cmd, resp, &applet);

        if (applet) {
            return selected;
        }
    }
    /* Table 11.1 defines six values of P1; no other bit pattern selects anything. */
    switch (cmd->p1) {
    case P1_BY_FILE_ID:
    case P1_CHILD_DF:
    case P1_PARENT_DF:
    case P1_BY_DF_NAME:
    case P1_PATH_FROM_MF:
    case P1_PATH_FROM_CURRENT_DF:
        break;
    default:
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (returns != P2_RETURN_FCP && returns != P2_RETURN_NOTHING) {
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (cmd->p1 == P1_BY_DF_NAME) {
        if ((cmd->p2 & P2_SESSION_MASK) != P2_SESSION_ACTIVATE && (cmd->p2 & P2_SESSION_MASK) != P2_SESSION_TERMINATE) {
            return URDOS_SW_INCORRECT_P1P2;
        }
        terminate = (cmd->p2 & P2_SESSION_MASK) == P2_SESSION_TERMINATE;
    } else if ((cmd->p2 & (P2_SESSION_MASK | P2_OCCURRENCE_MASK)) != 0u) {
        /* Session control and occurrence belong to selection by DF name; b2 b1 "shall be set to 0" otherwise. */
        return URDOS_SW_INCORRECT_P1P2;
    }
    if (!urdos_card_has_files(card)) {
        return URDOS_SW_TECHNICAL_PROBLEM;
    }

    switch (cmd->p1) {
    case P1_BY_FILE_ID:
        if (cmd->data_len == 0u) {
            /* "If P1 = '00' and the data field is empty, then P2 shall be set to '0C'": the MF becomes current. */
            if (returns != P2_RETURN_NOTHING) {
                return URDOS_SW_INCORRECT_P1P2;
            }
            node = urdos_fs_mf(card->fs);
            break;
        }
        if (cmd->data_len != 2u) {
            return URDOS_SW_LC_INCONSISTENT;
        }
        node = by_file_id(card, fid_at(cmd->data));
        break;
    case P1_CHILD_DF:
        if (cmd->data_len != 2u) {
            return URDOS_SW_LC_INCONSISTENT;
        }
        node = urdos_fs_child(card->fs, card->sel.df, fid_at(cmd->data));
        if (node != URDOS_NODE_NONE && (!urdos_fs_info(card->fs, node, &info) || info.kind != URDOS_FILE_DF)) {
            node = URDOS_NODE_NONE;
        }
        break;
    case P1_PARENT_DF:
        if (cmd->data_len != 0u) {
            return URDOS_SW_LC_INCONSISTENT;
        }
        if (urdos_fs_info(card->fs, card->sel.df, &info) && info.kind != URDOS_FILE_MF) {
            node = info.parent;
        }
        break;
    case P1_BY_DF_NAME:
        if (cmd->data_len == 0u || cmd->data_len > URDOS_DF_NAME_MAX) {
            return URDOS_SW_LC_INCONSISTENT;
        }
        node = by_df_name(card, cmd->p2 & P2_OCCURRENCE_MASK, cmd->data, cmd->data_len);
        break;
    default:
        /* Clause 8.4.2: a path is never empty, and it is a whole number of identifiers. */
        if (cmd->data_len == 0u || (cmd->data_len & 1u) != 0u) {
            return URDOS_SW_LC_INCONSISTENT;
        }
        node = urdos_file_by_path(card, (cmd->p1 == P1_PATH_FROM_MF) ? urdos_fs_mf(card->fs) : card->sel.df, cmd->data, cmd->data_len,
                                  cmd->p1 == P1_PATH_FROM_MF);
        break;
    }

    if (node == URDOS_NODE_NONE || !urdos_fs_info(card->fs, node, &info)) {
        return URDOS_SW_FILE_NOT_FOUND;
    }
    /*
     * TS 102 222 v17.1 clause 6.7.1: "Any files in the subtree of the DF/ADF are no longer accessible for any commands";
     * the terminated DF itself is selected, with '62 85' below.
     */
    if (urdos_fs_terminated_above(card->fs, node)) {
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    if (terminate && node != card->sel.adf) {
        /* Clause 8.5.3: only the application that is active can be closed. */
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    /*
     * Clause 8.8: "an application acquires exclusive access to a not-shareable file by
     * successfully selecting it. Access by any other application, including an attempt to
     * select the file, shall return the status word '6985'". The file named, and the directory
     * that becomes current with an EF, are both selected by this command.
     */
    if (!terminate && (urdos_exclusive_elsewhere(card, node) ||
                       (!urdos_fs_is_directory(info.kind) && urdos_exclusive_elsewhere(card, info.parent)))) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }

    if (returns == P2_RETURN_FCP) {
        resp->len = urdos_fcp_build(card, node, resp->buf);
        if (resp->len == 0u) {
            return URDOS_SW_TECHNICAL_PROBLEM;
        }
    }
    /* Table 10.9: a file that is not activated is selected with a warning. */
    if ((info.lcs & 0xFDu) == 0x04u) {
        sw = URDOS_SW_WARN_FILE_INVALIDATED;
    } else if ((info.lcs & 0xFCu) == 0x0Cu) {
        sw = URDOS_SW_WARN_FILE_TERMINATED;
    }

    if (terminate) {
        /* "The current directory, current EF and current application are the same as after the ATR." Row A169: a transfer ends. */
        urdos_tag_pointer_end(card, &card->sel);
        after_atr(card);
        return sw;
    }
    /*
     * Clause 8.5.1.2: the last active application is found again in a later card session, so it
     * goes to the storage, before anything of the selection changes. Not written, nothing is
     * selected: '64 00' (the column of SELECT has no '65 81').
     */
    if (cmd->p1 == P1_BY_DF_NAME && !urdos_fs_set_last_application(card->fs, node)) {
        return URDOS_SW_EXEC_MEMORY_UNCHANGED;
    }
    /* Row A169: the selection changes the current EF and tag pointer (clause 11.1.1.1), and aborts a transfer (clause 11.3.0). */
    urdos_tag_pointer_end(card, &card->sel);
    if (urdos_fs_is_directory(info.kind)) {
        /* Clause 8.4.1: a directory becomes the current directory and there is no current EF. */
        card->sel.df = node;
        card->sel.ef = URDOS_NODE_NONE;
    } else {
        card->sel.df = info.parent;
        card->sel.ef = node;
    }
    /* Clause 11.1.1.1: after a successful selection the record pointer and the current tag pointer are undefined. */
    card->sel.record = 0u;
    urdos_tag_pointer_clear(&card->sel);
    if (cmd->p1 == P1_BY_DF_NAME) {
        /* Clauses 8.5.2 and 8.5.4: the application session starts, or starts again. */
        card->sel.adf = node;
        card->sel.application_initialized = false;
        /* An application of the file system is selected: a security domain that was is not any more, nor its session. */
        card->sel.application = URDOS_APPLICATION_NONE;
        card->sel.domain_platform = false;
        urdos_domain_session_end(card, card->channel);
    }
    return sw;
}

/* An applet the selection replaced is deselected, one that stays gets a name nothing matched (the runtime's selection). */
urdos_sw urdos_cmd_select(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_selection before = card->sel;

    return urdos_applet_rt_after_select(card, &before, cmd, resp, select_file(card, cmd, resp));
}
