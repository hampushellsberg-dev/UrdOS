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
 * UrdOS: TERMINATE DF, TERMINATE EF and TERMINATE CARD USAGE. TS 102 222 v17.1 clauses 6.7, 6.8 and 6.9 (Tables 10 to
 * 15), from the terminal; TS 102 226 v19 Table 7.1 does not list them, so no remote file management script has them.
 *
 * The termination state is the life cycle status integer of Table 11.7b of TS 102 221 v18.4, '0C', kept in the file's
 * node (urdos/fs.h) and irreversible there: urdos_fs_set_lcs takes no state back from it. What follows from it for the
 * other commands is urdos_admin_gate's: "the DF/ADF shall no longer be available for any command except for the
 * SELECT and the DELETE FILE command. All other commands on the terminated DF/ADF shall return the status code '6900'"
 * (clauses 6.7.1, 6.8.1); a SELECT of it answers '62 85' (core/src/cmd_select.c).
 */
#include "admin.h"

/*
 * The access mode of TERMINATE: b6 of the AM byte, "terminate_ef" of an EF and "terminate_df" of
 * a DF in ISO/IEC 7816-4 Tables 16 and 17 as pySim reads them (pySim/ts_102_221.py _AM_DO_EF,
 * _AM_DO_DF; the standard is not in the library), beside DELETE FILE's b7 (urdos/access.h).
 */
#define ACCESS_TERMINATE 0x20u
/* TERMINATE CARD USAGE has no bit of its own: the MF's rule names its instruction in an AM_DO '84' (clause 9.2.2). */
#define INS_TERMINATE_CARD_USAGE 0xFEu

/* Tables 10, 12 and 14: P1 and P2 '00', no data field, no Le. */
static urdos_sw header_only(const urdos_command *cmd)
{
    if (cmd->p1 != 0u || cmd->p2 != 0u) {
        return URDOS_SW_WRONG_P1P2;
    }
    return (cmd->data_len != 0u) ? URDOS_SW_WRONG_LENGTH : URDOS_SW_OK;
}

/* The file into the termination state: '65 81' when the storage did not take it (Tables 11, 13 and 15). */
static urdos_sw terminate(urdos_card *card, urdos_node file)
{
    return urdos_fs_set_lcs(card->fs, file, URDOS_LCS_TERMINATED) ? URDOS_SW_OK : URDOS_SW_EXEC_MEMORY_PROBLEM;
}

/* ---- TERMINATE EF, clause 6.8 ---- */

urdos_sw urdos_cmd_terminate_ef(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_node ef = card->sel.ef;
    urdos_sw sw;

    (void)resp;
    sw = header_only(cmd);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* "the currently selected EF": '69 86', "command not allowed (no EF selected)", the row Table 13 has for it. */
    if (!urdos_card_has_files(card) || ef == URDOS_NODE_NONE) {
        return URDOS_SW_NO_EF_SELECTED;
    }
    /* Terminated already, or in a terminated DF's subtree: no command but SELECT and DELETE FILE (clauses 6.7.1, 6.8.1). */
    if (urdos_fs_terminated(card->fs, ef)) {
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    /* "The command can be performed only if the security status satisfies the Security Attributes defined for this command." */
    sw = urdos_access_check(card, ef, ACCESS_TERMINATE);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* "If an EF is indicated as not-shareable ... and is the current EF of one application, then another application cannot terminate it." */
    if (urdos_exclusive_elsewhere(card, ef)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    return terminate(card, ef);
}

/* ---- TERMINATE DF, clause 6.7 ---- */

urdos_sw urdos_cmd_terminate_df(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_file_info info;
    urdos_node df = card->sel.df;
    urdos_sw sw;

    (void)resp;
    sw = header_only(cmd);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (!urdos_card_has_files(card) || !urdos_fs_info(card->fs, df, &info) || !urdos_fs_is_directory(info.kind)) {
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    /*
     * "the currently selected DF/ADF": the MF is the card's, and its termination is TERMINATE CARD USAGE's (clause 6.9),
     * which leaves STATUS working; a TERMINATE DF of it would leave SELECT and DELETE FILE and nothing to delete.
     */
    if (info.kind == URDOS_FILE_MF || urdos_fs_terminated(card->fs, df)) {
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    sw = urdos_access_check(card, df, ACCESS_TERMINATE);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* "If a DF is indicated as not-shareable ... and is the current DF of one application, then another application cannot terminate it." */
    if (urdos_exclusive_elsewhere(card, df)) {
        return URDOS_SW_CONDITIONS_NOT_SATISFIED;
    }
    return terminate(card, df);
}

/* ---- TERMINATE CARD USAGE, clause 6.9 ---- */

bool urdos_card_usage_terminated(const urdos_card *card)
{
    urdos_file_info info;

    return urdos_card_has_files(card) && urdos_fs_info(card->fs, urdos_fs_mf(card->fs), &info) && URDOS_LCS_IS_TERMINATED(info.lcs);
}

/* After it every channel is where "an implicit selection of the MF" leaves it: the MF current, no EF, no application. */
static void select_mf(urdos_selection *sel, urdos_node mf)
{
    sel->df = mf;
    sel->ef = URDOS_NODE_NONE;
    sel->adf = URDOS_NODE_NONE;
    sel->record = 0u;
    sel->application_initialized = false;
    urdos_tag_pointer_clear(sel);
}

urdos_sw urdos_cmd_terminate_card_usage(urdos_card *card, const urdos_command *cmd, urdos_response *resp)
{
    urdos_node mf;
    urdos_sw sw;
    uint8_t n;

    (void)resp;
    sw = header_only(cmd);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (!urdos_card_has_files(card)) {
        return URDOS_SW_SECURITY_NOT_SATISFIED;
    }
    mf = urdos_fs_mf(card->fs);
    /* "An appropriate security rule is to be setup and fulfilled": the MF's rule for the instruction 'FE'. */
    sw = urdos_access_check_ins(card, mf, INS_TERMINATE_CARD_USAGE);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /*
     * "the irreversible transition of the UICC into the termination state": on an eUICC the UICC the terminal sees
     * is the enabled profile (TS 102 222 v17.1 clause 1: "the provisions ... apply to the logical UICC"), so its MF
     * goes to the termination state; the eUICC's own functions stay, so that the profile can be disabled or deleted.
     */
    sw = terminate(card, mf);
    if (sw != URDOS_SW_OK) {
        return sw;
    }
    /* "Use of this command gives an implicit selection of the MF." */
    select_mf(&card->sel, mf);
    for (n = 0u; n < URDOS_CHANNELS_MAX; n++) {
        if ((card->channels_open & (1ul << n)) != 0u && n != card->channel) {
            select_mf(&card->channels[n], mf);
        }
    }
    return URDOS_SW_OK;
}

/* ---- what the other commands find ---- */

/*
 * While the enabled profile's card usage is terminated: "no other than the STATUS command shall be
 * supported by the UICC" (clause 6.9.1). GET RESPONSE delivers STATUS's data; MANAGE CHANNEL, SELECT by
 * DF name and the commands of a security domain of the eUICC selected on the channel (the ISD-R, the
 * ECASD) stay, so that the LPA or the IPA can still disable or delete the profile (SGP.22 v2.7 clause
 * 5.7). The rest is '6E 00', the one error of Table 10.16 every column has (as for a TERMINATED card).
 */
static bool usage_allows(const urdos_card *card, int index, const urdos_command *cmd)
{
    if (index == (int)URDOS_CMD_STATUS || index == (int)URDOS_CMD_GET_RESPONSE || index == (int)URDOS_CMD_MANAGE_CHANNEL) {
        return true;
    }
    if (index == (int)URDOS_CMD_SELECT && cmd->p1 == 0x04u) {
        return true;
    }
    return card->sel.application == URDOS_APPLICATION_ISD_R || card->sel.application == URDOS_APPLICATION_ECASD;
}

/* The file a command of Table 10.5 works on before its handler names one: its current directory or application. */
static bool on_terminated(const urdos_card *card, int index)
{
    switch (index) {
    case URDOS_CMD_STATUS:
    case URDOS_CMD_CREATE_FILE:
        /* STATUS: "information concerning the current directory"; CREATE FILE: "under the current directory". */
        return urdos_fs_terminated(card->fs, card->sel.df);
    case URDOS_CMD_AUTHENTICATE:
    case URDOS_CMD_AUTHENTICATE_ODD:
    case URDOS_CMD_GET_IDENTITY:
        /* The commands of the current application, on its ADF. */
        return card->sel.adf != URDOS_NODE_NONE && urdos_fs_terminated(card->fs, card->sel.adf);
    default:
        return false;
    }
}

urdos_sw urdos_admin_gate(urdos_card *card, int index, const urdos_command *cmd)
{
    urdos_sw sw = urdos_suspend_before(card, index, cmd);

    if (sw != URDOS_SW_OK) {
        return sw;
    }
    if (!urdos_card_has_files(card)) {
        return URDOS_SW_OK;
    }
    if (urdos_card_usage_terminated(card)) {
        return usage_allows(card, index, cmd) ? URDOS_SW_OK : URDOS_SW_CLA_NOT_SUPPORTED;
    }
    if (on_terminated(card, index)) {
        return URDOS_SW_NOT_ALLOWED_NO_INFO;
    }
    /* What the next command reads of the test configuration state is settled first (Annex N.2.1); a failed write is the commit's. */
    (void)urdos_test_config_settle(card);
    return URDOS_SW_OK;
}
