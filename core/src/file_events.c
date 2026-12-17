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
 * UrdOS: the file updates of the CAT Runtime Environment's events, noted by the commands that make them.
 *
 * TS 102 241 v18.1 clause 6.2 (pages 19 to 22): EVENT_EXTERNAL_FILE_UPDATE "Upon successful execution of an UPDATE BINARY or
 * UPDATE RECORD or INCREASE or SET DATA APDU command (sent by the Terminal and received by the UICC on the I/O line)", and
 * EVENT_REMOTE_FILE_UPDATE "on successful execution of a Remote File Management (RFM) command string containing one or
 * several UPDATE BINARY or UPDATE RECORD or INCREASE or SET DATA APDU commands". 3GPP TS 31.130 v19.2.0 clause 6.2 (pages 11
 * and 12): EVENT_UNFORMATTED_SMS_PP_UPD "Upon reception of an unformatted Short Message Point to Point ... via UPDATE RECORD
 * EFSMS APDU".
 *
 * The handlers of the four commands note what they wrote into the card's scratch (card->file_seen), whoever called them; the
 * terminal's dispatch (core/src/card.c) and the RFM session's (core/src/rfm.c) take the scratch into the queue once the
 * command answered '90 00', and core/src/toolkit.c raises the queue after the command (urdos_toolkit_raise_updates). A
 * FileView of uicc.access calls the same handlers and takes nothing: an applet's own access is no command of the terminal's
 * nor of an RFM string. The File List is the file's path from the MF, the identifiers of its directories ("If a SFI
 * referencing is used in the APDU Command, it shall be converted to its File Identifier"); a file of an ADF is
 * '3F00 7FFF' and its path in the ADF, with the ADF's name as the AID.
 */
#include <string.h>

#include "internal.h"

/* TS 101 220 v19 Table 7.23 (page 20): the File Update Information tag '3B', with comprehension required as the runtime's. */
#define TAG_FUI 0xBBu
/* TS 31.102 v19.5 clause 4.2.25 (page 49): EF SMS '6F3C', linear fixed, in DF Telecom '7F10' or in an ADF (TS 31.130 clause 6.2). */
#define FID_SMS 0x6F3Cu
#define FID_TELECOM 0x7F10u
#define FID_MF 0x3F00u
#define FID_ADF 0x7FFFu
#define PATH_DEPTH 7u

/* The path of `node` from the MF into `u` (its AID for a file of an ADF); false when it is no file or does not fit. */
static bool path_of(const urdos_card *card, urdos_node node, urdos_tk_update *u)
{
    uint16_t fids[PATH_DEPTH];
    uint8_t n = 0u;
    uint8_t k;
    urdos_node at = node;
    urdos_file_info info;

    u->aid_len = 0u;
    for (;;) {
        if (!urdos_fs_info(card->fs, at, &info)) {
            return false;
        }
        if (info.kind == URDOS_FILE_MF) {
            break;
        }
        if (n >= PATH_DEPTH) {
            return false;
        }
        if (info.kind == URDOS_FILE_ADF) {
            uint8_t name[URDOS_DF_NAME_MAX];
            size_t len = urdos_fs_df_name(card->fs, at, name);

            if (len == 0u || len > sizeof(u->aid)) {
                return false;
            }
            memcpy(u->aid, name, len);
            u->aid_len = (uint8_t)len;
            fids[n++] = FID_ADF;
            break;
        }
        fids[n++] = info.fid;
        at = info.parent;
    }
    u->path[0] = (uint8_t)(FID_MF >> 8);
    u->path[1] = (uint8_t)FID_MF;
    u->path_len = 2u;
    for (k = n; k > 0u; k--) {
        if (u->path_len + 2u > sizeof(u->path)) {
            return false;
        }
        u->path[u->path_len++] = (uint8_t)(fids[k - 1u] >> 8);
        u->path[u->path_len++] = (uint8_t)fids[k - 1u];
    }
    return true;
}

void urdos_file_event_begin(urdos_card *card)
{
    card->file_seen.kind = 0u;
    card->file_seen.info_len = 0u;
    card->file_aborted = false;
}

/* One File Update Information object of `len` octets onto the scratch of `ef`; a file the scratch does not hold yet first. */
static void note(urdos_card *card, urdos_node ef, const uint8_t *value, uint8_t len)
{
    urdos_tk_update *u = &card->file_seen;

    if (u->kind == 0u || u->node != ef) {
        memset(u, 0, sizeof(*u));
        if (!path_of(card, ef, u)) {
            u->kind = 0u;
            return;
        }
        u->node = ef;
        u->kind = URDOS_TK_UPDATE_EXTERNAL;
    }
    /* NOTE 2 of clause 6.2: at most three objects (an abort, and a completion's two); what does not fit is not noted. */
    if ((unsigned)u->info_len + 2u + len > sizeof(u->info)) {
        return;
    }
    u->info[u->info_len] = TAG_FUI;
    u->info[u->info_len + 1u] = len;
    memcpy(&u->info[u->info_len + 2u], value, len);
    u->info_len = (uint8_t)(u->info_len + 2u + len);
}

void urdos_file_event_position(urdos_card *card, urdos_node ef, uint16_t position, uint16_t count)
{
    uint8_t value[4];

    /* "Byte(s) 3 to 4 Position, 5 to 6 Number of bytes updated" (page 20). */
    value[0] = (uint8_t)(position >> 8);
    value[1] = (uint8_t)position;
    value[2] = (uint8_t)(count >> 8);
    value[3] = (uint8_t)count;
    note(card, ef, value, 4u);
}

/* `v` in its fewest octets, big-endian (at least one): the count. */
static uint8_t octets(uint32_t v, uint8_t *out)
{
    uint8_t n = (v > 0xFFFFFFu) ? 4u : (v > 0xFFFFu) ? 3u : (v > 0xFFu) ? 2u : 1u;
    uint8_t i;

    for (i = 0u; i < n; i++) {
        out[i] = (uint8_t)(v >> (8u * (n - 1u - i)));
    }
    return n;
}

void urdos_file_event_object(urdos_card *card, urdos_node ef, uint32_t tag, uint32_t value_len, bool deleted)
{
    uint8_t value[4];

    /* "BER-TLV Tag of the updated data object 1<=T<=3"; then, updated, "Length of the BER-TLV Value ... 1<=L<=4" (page 20). */
    note(card, ef, value, octets(tag, value));
    if (!deleted) {
        note(card, ef, value, octets(value_len, value));
    }
}

/* EF SMS of DF Telecom or of an ADF (TS 31.130 v19.2.0 clause 6.2, page 10: "under the DFTelecom or under any ADF"). */
static bool is_ef_sms(const urdos_card *card, urdos_node ef)
{
    urdos_file_info info;
    urdos_file_info parent;

    if (!urdos_fs_info(card->fs, ef, &info) || info.fid != FID_SMS || info.kind != URDOS_FILE_EF_LINEAR_FIXED ||
        !urdos_fs_info(card->fs, info.parent, &parent)) {
        return false;
    }
    if (parent.kind == URDOS_FILE_ADF) {
        return true;
    }
    return parent.kind == URDOS_FILE_DF && parent.fid == FID_TELECOM && urdos_fs_info(card->fs, parent.parent, &info) &&
           info.kind == URDOS_FILE_MF;
}

static void push(urdos_card *card, const urdos_tk_update *u)
{
    /*
     * A queue that is full takes no more: TS 102 241 v18.1 clause 6.2 NOTE 4 and NOTE 5 leave
     * the number of updated files of an RFM command string to the implementation and let its
     * list be truncated; a terminal's update past the eighth waiting is not reported.
     */
    if (card->toolkit.updates >= URDOS_TK_UPDATES_MAX) {
        return;
    }
    card->file_updates[card->toolkit.updates] = *u;
    card->toolkit.updates++;
}

void urdos_file_event_abort(urdos_card *card, const urdos_selection *sel)
{
    card->file_aborted = true;
    card->file_abort_ef = sel->ef;
    card->file_abort_tag = sel->tag.tag;
}

void urdos_file_event_take_abort(urdos_card *card, bool remote)
{
    urdos_tk_update *u;
    uint8_t value[4];
    uint8_t n;

    if (!card->file_aborted) {
        return;
    }
    card->file_aborted = false;
    if (card->toolkit.updates >= URDOS_TK_UPDATES_MAX) {
        return;
    }
    /* Its own entry, in the queue's place: the command's other updates may be of another file (an SFI). */
    u = &card->file_updates[card->toolkit.updates];
    memset(u, 0, sizeof(*u));
    if (!path_of(card, card->file_abort_ef, u)) {
        return;
    }
    n = octets(card->file_abort_tag, value);
    u->node = card->file_abort_ef;
    u->kind = remote ? (uint8_t)URDOS_TK_UPDATE_REMOTE : (uint8_t)URDOS_TK_UPDATE_EXTERNAL;
    u->command = card->toolkit.updates_command;
    u->info[0] = TAG_FUI;
    u->info[1] = n;
    memcpy(&u->info[2], value, n);
    u->info_len = (uint8_t)(2u + n);
    card->toolkit.updates++;
}

void urdos_file_event_take(urdos_card *card, bool remote)
{
    urdos_tk_update *u = &card->file_seen;

    if (u->kind == 0u || u->info_len == 0u) {
        u->kind = 0u;
        return;
    }
    u->kind = remote ? (uint8_t)URDOS_TK_UPDATE_REMOTE : (uint8_t)URDOS_TK_UPDATE_EXTERNAL;
    u->command = card->toolkit.updates_command;
    push(card, u);
    /*
     * The terminal's UPDATE RECORD of EF SMS stores a short message (TS 31.130 v19.2.0 clause 6.2): the record it updated,
     * "Position = Absolute Record number" of its File Update Information (TS 102 241 v18.1 page 20), read when it is raised.
     */
    if (!remote && u->info_len == 6u && is_ef_sms(card, u->node)) {
        urdos_tk_update sms = *u;

        sms.kind = URDOS_TK_UPDATE_SMS;
        sms.info[0] = u->info[3];
        sms.info_len = 1u;
        push(card, &sms);
    }
    u->kind = 0u;
}

bool urdos_file_event_path(const urdos_card *card, urdos_node node, urdos_tk_update *out)
{
    memset(out, 0, sizeof(*out));
    return path_of(card, node, out);
}

void urdos_file_event_drop(urdos_card *card, const urdos_tk_update *gone)
{
    uint8_t i = 0u;

    /*
     * Clause 6.2 (page 22): "In case of an update or increase to a file that is deleted within the same command string the
     * file shall not be included in the File List TLV for this event": the file, and with a DF the files under it.
     */
    while (i < card->toolkit.updates) {
        const urdos_tk_update *u = &card->file_updates[i];

        if (u->kind == URDOS_TK_UPDATE_REMOTE && u->command == card->toolkit.updates_command && u->aid_len == gone->aid_len &&
            memcmp(u->aid, gone->aid, gone->aid_len) == 0 && u->path_len >= gone->path_len &&
            memcmp(u->path, gone->path, gone->path_len) == 0) {
            memmove(&card->file_updates[i], &card->file_updates[i + 1u], (size_t)(card->toolkit.updates - i - 1u) * sizeof(urdos_tk_update));
            card->toolkit.updates--;
        } else {
            i++;
        }
    }
}
